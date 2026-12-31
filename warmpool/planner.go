// Package warmpool provides a deterministic sliding-window popularity tracker
// and warm-pod pool shift planner, plus per-session scoped token isolation and
// immediate revocation on pod reclamation, eviction, or session end.
package warmpool

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// ActionHold indicates a toolset warm-pod count remains unchanged.
	ActionHold = "hold"

	// ActionScaleUp indicates a toolset warm-pod count should increase.
	ActionScaleUp = "scale_up"

	// ActionDrainAndReclaim indicates excess warm pods should be drained and reclaimed.
	ActionDrainAndReclaim = "drain_and_reclaim"
)

var (
	// ErrStalePlan is returned by Planner.Apply when attempting to commit a ShiftPlan
	// that is stale, superseded, or overlapping with an already-applied generation.
	ErrStalePlan = errors.New("stale shift plan")

	// ErrInvalidPlan is returned by Planner.Apply when attempting to commit a ShiftPlan
	// that was not issued by this planner for the current generation, was tampered with,
	// or violates target/pool bounds.
	ErrInvalidPlan = errors.New("invalid shift plan")
)

// ToolsetBounds defines optional per-toolset warm-pod limits.
type ToolsetBounds struct {
	Min int
	Max int
}

// Config configures the sliding-window popularity planner.
type Config struct {
	// Window is the sliding-window duration over which demand events are counted.
	Window time.Duration
	// MinTotal is the minimum total number of warm pods across all toolsets.
	MinTotal int
	// MaxTotal is the maximum total number of warm pods across all toolsets.
	MaxTotal int
	// Cooldown is the minimum duration between changes for a given toolset.
	Cooldown time.Duration
	// HysteresisRatio is the minimum relative pod-count change (0..1) required
	// to shift capacity away from an existing non-zero allocation.
	HysteresisRatio float64
	// MinDelta is the minimum absolute pod count change required before emitting
	// a shift action (defaults to 1 when <= 0).
	MinDelta int
	// ToolsetBounds specifies optional per-toolset [Min, Max] bounds.
	ToolsetBounds map[string]ToolsetBounds
}

// Validate checks that Config values are coherent and bounded.
func (c Config) Validate() error {
	if c.Window <= 0 {
		return errors.New("window must be positive")
	}
	if c.MinTotal < 0 {
		return errors.New("minTotal must not be negative")
	}
	if c.MaxTotal < c.MinTotal {
		return fmt.Errorf("maxTotal (%d) must be >= minTotal (%d)", c.MaxTotal, c.MinTotal)
	}
	if c.Cooldown < 0 {
		return errors.New("cooldown must not be negative")
	}
	if math.IsNaN(c.HysteresisRatio) || math.IsInf(c.HysteresisRatio, 0) || c.HysteresisRatio < 0 || c.HysteresisRatio > 1 {
		return fmt.Errorf("hysteresisRatio (%v) must be a finite number within [0, 1]", c.HysteresisRatio)
	}
	sumMin := 0
	sumMax := 0
	allBoundedMax := len(c.ToolsetBounds) > 0
	for name, b := range c.ToolsetBounds {
		if b.Min < 0 {
			return fmt.Errorf("toolset %q min bound must not be negative", name)
		}
		if b.Max < 0 {
			return fmt.Errorf("toolset %q max bound must not be negative", name)
		}
		if b.Max > 0 && b.Max < b.Min {
			return fmt.Errorf("toolset %q max bound (%d) must be >= min bound (%d)", name, b.Max, b.Min)
		}
		if b.Min > math.MaxInt-sumMin {
			return errors.New("sum of toolset min bounds overflows int")
		}
		sumMin += b.Min
		if b.Max == 0 {
			allBoundedMax = false
		} else if allBoundedMax {
			if b.Max > math.MaxInt-sumMax {
				sumMax = math.MaxInt
			} else {
				sumMax += b.Max
			}
		}
	}
	if sumMin > c.MaxTotal {
		return fmt.Errorf("sum of toolset min bounds (%d) exceeds maxTotal (%d)", sumMin, c.MaxTotal)
	}
	if allBoundedMax && sumMax < c.MinTotal {
		return fmt.Errorf("unreachable minTotal (%d): sum of toolset max bounds is %d", c.MinTotal, sumMax)
	}
	return nil
}

func (c Config) effectiveMinDelta() int {
	if c.MinDelta <= 0 {
		return 1
	}
	return c.MinDelta
}

// PoolAction describes the planned warm-pod adjustment for a single toolset.
type PoolAction struct {
	Toolset        string `json:"toolset"`
	Action         string `json:"action"`
	Current        int    `json:"current"`
	Target         int    `json:"target"`
	Delta          int    `json:"delta"`
	Demand         int    `json:"demand"`
	CooldownActive bool   `json:"cooldownActive,omitempty"`
	Reason         string `json:"reason"`
}

// ShiftPlan is the deterministic output of Planner.Plan.
type ShiftPlan struct {
	PlanID       string       `json:"planId,omitempty"`
	Generation   uint64       `json:"generation"`
	Timestamp    time.Time    `json:"timestamp"`
	WindowStart  time.Time    `json:"windowStart"`
	WindowEnd    time.Time    `json:"windowEnd"`
	TotalCurrent int          `json:"totalCurrent"`
	TotalTarget  int          `json:"totalTarget"`
	Actions      []PoolAction `json:"actions"`
	ScalingUp    []string     `json:"scalingUp,omitempty"`
	Draining     []string     `json:"draining,omitempty"`
}

type issuedPlan struct {
	generation uint64
	planID     string
	digest     string
}

type demandEvent struct {
	toolset string
	weight  int
	at      time.Time
}

// Planner tracks sliding-window toolset demand and computes deterministic
// warm-pod shift plans with hysteresis and cooldown protection.
type Planner struct {
	mu           sync.Mutex
	instanceID   string
	cfg          Config
	events       []demandEvent
	current      map[string]int
	lastShiftAt  map[string]time.Time
	knownToolset map[string]struct{}
	planSeq      uint64
	appliedGen   uint64
	latestPlan   *issuedPlan
}

// NewPlanner constructs a validated warm-pod popularity planner.
func NewPlanner(cfg Config, initial map[string]int) (*Planner, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	var idBuf [16]byte
	if _, err := rand.Read(idBuf[:]); err != nil {
		return nil, fmt.Errorf("generate planner instance id: %w", err)
	}
	p := &Planner{
		instanceID:   hex.EncodeToString(idBuf[:]),
		cfg:          cfg,
		current:      make(map[string]int, len(initial)),
		lastShiftAt:  make(map[string]time.Time),
		knownToolset: make(map[string]struct{}, len(initial)+len(cfg.ToolsetBounds)),
	}
	for name := range cfg.ToolsetBounds {
		p.knownToolset[name] = struct{}{}
	}
	for name, count := range initial {
		if count < 0 {
			return nil, fmt.Errorf("initial warm-pod count for %q must not be negative", name)
		}
		p.current[name] = count
		p.knownToolset[name] = struct{}{}
	}
	return p, nil
}

// Record records a demand event for toolset at timestamp at with unit weight 1.
func (p *Planner) Record(toolset string, at time.Time) error {
	return p.RecordWeight(toolset, 1, at)
}

// RecordWeight records a weighted demand event for toolset at timestamp at.
func (p *Planner) RecordWeight(toolset string, weight int, at time.Time) error {
	toolset = strings.TrimSpace(toolset)
	if toolset == "" {
		return errors.New("toolset name must not be empty")
	}
	if weight <= 0 {
		return fmt.Errorf("weight (%d) must be positive", weight)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.events = append(p.events, demandEvent{
		toolset: toolset,
		weight:  weight,
		at:      at,
	})
	p.knownToolset[toolset] = struct{}{}
	return nil
}

func saturatingAddInt(a, b int) int {
	if b > 0 && a > math.MaxInt-b {
		return math.MaxInt
	}
	return a + b
}

func (p *Planner) pruneLocked(windowStart, windowEnd time.Time) map[string]int {
	kept := p.events[:0]
	counts := make(map[string]int)
	for _, ev := range p.events {
		if ev.at.After(windowEnd) {
			kept = append(kept, ev)
			continue
		}
		if !ev.at.Before(windowStart) {
			counts[ev.toolset] = saturatingAddInt(counts[ev.toolset], ev.weight)
			kept = append(kept, ev)
		}
	}
	p.events = kept
	return counts
}

// Demand returns the current sliding-window demand counts per toolset at now.
func (p *Planner) Demand(now time.Time) map[string]int {
	p.mu.Lock()
	defer p.mu.Unlock()
	windowStart := now.Add(-p.cfg.Window)
	return p.pruneLocked(windowStart, now)
}

// Plan computes a deterministic warm-pod shift plan at timestamp now without
// mutating current pool counts. Call Apply to commit the emitted plan.
func (p *Planner) Plan(now time.Time) ShiftPlan {
	p.mu.Lock()
	defer p.mu.Unlock()

	windowStart := now.Add(-p.cfg.Window)
	demand := p.pruneLocked(windowStart, now)

	// Collect deterministic sorted universe of toolsets.
	toolsets := make([]string, 0, len(p.knownToolset))
	for name := range p.knownToolset {
		toolsets = append(toolsets, name)
	}
	sort.Strings(toolsets)

	totalCurrent := 0
	totalDemand := 0
	totalDemandFloat := 0.0
	for _, name := range toolsets {
		totalCurrent += p.current[name]
		totalDemand = saturatingAddInt(totalDemand, demand[name])
		totalDemandFloat += float64(demand[name])
	}

	rawTargets := p.computeTargets(toolsets, demand, totalDemand, totalDemandFloat)
	minDelta := p.cfg.effectiveMinDelta()

	// Apply per-toolset cooldown, min-delta, and hysteresis.
	finalTargets := make(map[string]int, len(toolsets))
	cooldownActive := make(map[string]bool, len(toolsets))
	reasons := make(map[string]string, len(toolsets))

	for _, name := range toolsets {
		cur := p.current[name]
		tgt := rawTargets[name]
		if tgt == cur {
			finalTargets[name] = cur
			reasons[name] = "steady_state"
			continue
		}

		// Cooldown check.
		if p.cfg.Cooldown > 0 {
			if last, ok := p.lastShiftAt[name]; ok && now.Sub(last) < p.cfg.Cooldown {
				finalTargets[name] = cur
				cooldownActive[name] = true
				reasons[name] = "cooldown_active"
				continue
			}
		}

		// Minimum absolute delta check.
		diff := tgt - cur
		if diff < 0 {
			diff = -diff
		}
		if diff < minDelta {
			finalTargets[name] = cur
			reasons[name] = "below_min_delta"
			continue
		}

		// Hysteresis check: compare target pod count against current pod count
		// so single-toolset and equal-demand scaling proceed normally while small
		// relative fluctuations are suppressed.
		if p.cfg.HysteresisRatio > 0 && cur > 0 {
			relChange := math.Abs(float64(tgt-cur)) / float64(cur)
			if relChange < p.cfg.HysteresisRatio {
				finalTargets[name] = cur
				reasons[name] = "hysteresis_hold"
				continue
			}
		}

		finalTargets[name] = tgt
		if tgt > cur {
			reasons[name] = "demand_scale_up"
		} else {
			reasons[name] = "demand_drain_reclaim"
		}
	}

	// Enforce hard per-toolset [Min, Max] and pool-wide [MinTotal, MaxTotal] bounds
	// after cooldown/hysteresis/min-delta holds.
	finalTargets = p.enforcePoolBounds(toolsets, demand, finalTargets, cooldownActive, reasons)

	actions := make([]PoolAction, 0, len(toolsets))
	var scalingUp, draining []string
	totalTarget := 0
	for _, name := range toolsets {
		cur := p.current[name]
		tgt := finalTargets[name]
		delta := tgt - cur
		totalTarget += tgt
		act := ActionHold
		if delta > 0 {
			act = ActionScaleUp
			scalingUp = append(scalingUp, name)
		} else if delta < 0 {
			act = ActionDrainAndReclaim
			draining = append(draining, name)
		}
		actions = append(actions, PoolAction{
			Toolset:        name,
			Action:         act,
			Current:        cur,
			Target:         tgt,
			Delta:          delta,
			Demand:         demand[name],
			CooldownActive: cooldownActive[name],
			Reason:         reasons[name],
		})
	}

	p.planSeq++
	plan := ShiftPlan{
		Generation:   p.planSeq,
		Timestamp:    now,
		WindowStart:  windowStart,
		WindowEnd:    now,
		TotalCurrent: totalCurrent,
		TotalTarget:  totalTarget,
		Actions:      actions,
		ScalingUp:    scalingUp,
		Draining:     draining,
	}
	dig := computePlanDigest(p.instanceID, plan)
	plan.PlanID = "plan-" + dig[:24]
	p.latestPlan = &issuedPlan{
		generation: plan.Generation,
		planID:     plan.PlanID,
		digest:     dig,
	}
	return plan
}

func computePlanDigest(instanceID string, plan ShiftPlan) string {
	h := sha256.New()
	fmt.Fprintf(h, "instance=%s\ngen=%d\nts=%d\nws=%d\nwe=%d\ntc=%d\ntt=%d\n",
		instanceID,
		plan.Generation,
		plan.Timestamp.UnixNano(),
		plan.WindowStart.UnixNano(),
		plan.WindowEnd.UnixNano(),
		plan.TotalCurrent,
		plan.TotalTarget,
	)
	for _, a := range plan.Actions {
		fmt.Fprintf(h, "a:%s|%s|%d|%d|%d|%d|%t|%s\n",
			a.Toolset, a.Action, a.Current, a.Target, a.Delta, a.Demand, a.CooldownActive, a.Reason,
		)
	}
	fmt.Fprintf(h, "up=%s\ndrain=%s\n", strings.Join(plan.ScalingUp, ","), strings.Join(plan.Draining, ","))
	return hex.EncodeToString(h.Sum(nil))
}

// Apply commits a ShiftPlan to the planner's current state and records shift
// timestamps for cooldown tracking. It rejects forged, mutated, out-of-bounds,
// negative-target, stale, or overlapping plans.
func (p *Planner) Apply(plan ShiftPlan) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if plan.Generation == 0 || plan.Generation <= p.appliedGen {
		return fmt.Errorf("%w: plan generation %d <= applied generation %d", ErrStalePlan, plan.Generation, p.appliedGen)
	}

	// Validate target counts and bounds explicitly before checking issued-plan identity.
	sumTarget := 0
	seen := make(map[string]struct{}, len(plan.Actions))
	for _, act := range plan.Actions {
		if strings.TrimSpace(act.Toolset) == "" {
			return fmt.Errorf("%w: action has empty toolset name", ErrInvalidPlan)
		}
		if _, dup := seen[act.Toolset]; dup {
			return fmt.Errorf("%w: duplicate action for toolset %q", ErrInvalidPlan, act.Toolset)
		}
		seen[act.Toolset] = struct{}{}
		if act.Target < 0 {
			return fmt.Errorf("%w: toolset %q has negative target %d", ErrInvalidPlan, act.Toolset, act.Target)
		}
		minB := p.toolsetMin(act.Toolset)
		maxB := p.toolsetMax(act.Toolset)
		if act.Target < minB || act.Target > maxB {
			return fmt.Errorf("%w: toolset %q target %d out of bounds [%d, %d]", ErrInvalidPlan, act.Toolset, act.Target, minB, maxB)
		}
		sumTarget += act.Target
	}
	if sumTarget != plan.TotalTarget {
		return fmt.Errorf("%w: sum of action targets (%d) != totalTarget (%d)", ErrInvalidPlan, sumTarget, plan.TotalTarget)
	}
	if sumTarget < p.cfg.MinTotal || sumTarget > p.cfg.MaxTotal {
		return fmt.Errorf("%w: totalTarget %d out of pool bounds [%d, %d]", ErrInvalidPlan, sumTarget, p.cfg.MinTotal, p.cfg.MaxTotal)
	}

	// Verify this exact plan was issued by this planner for the current generation.
	if p.latestPlan == nil {
		if plan.Generation <= p.planSeq {
			return fmt.Errorf("%w: plan generation %d was invalidated by an earlier apply", ErrStalePlan, plan.Generation)
		}
		return fmt.Errorf("%w: plan generation %d was not issued by this planner", ErrInvalidPlan, plan.Generation)
	}
	if plan.Generation < p.latestPlan.generation {
		return fmt.Errorf("%w: plan generation %d superseded by generation %d", ErrStalePlan, plan.Generation, p.latestPlan.generation)
	}
	if plan.Generation != p.latestPlan.generation {
		return fmt.Errorf("%w: plan generation %d was not issued by this planner (current %d)", ErrInvalidPlan, plan.Generation, p.latestPlan.generation)
	}
	gotDigest := computePlanDigest(p.instanceID, plan)
	if plan.PlanID == "" || plan.PlanID != p.latestPlan.planID || gotDigest != p.latestPlan.digest {
		return fmt.Errorf("%w: plan does not match the issued plan for generation %d", ErrInvalidPlan, plan.Generation)
	}

	for _, act := range plan.Actions {
		p.knownToolset[act.Toolset] = struct{}{}
		p.current[act.Toolset] = act.Target
		if act.Action != ActionHold {
			p.lastShiftAt[act.Toolset] = plan.Timestamp
		}
	}
	p.appliedGen = plan.Generation
	p.latestPlan = nil
	return nil
}

// Current returns a snapshot of the current warm-pod counts per toolset.
func (p *Planner) Current() map[string]int {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make(map[string]int, len(p.current))
	for k, v := range p.current {
		out[k] = v
	}
	return out
}

func (p *Planner) toolsetMin(name string) int {
	if b, ok := p.cfg.ToolsetBounds[name]; ok {
		return b.Min
	}
	return 0
}

func (p *Planner) toolsetMax(name string) int {
	if b, ok := p.cfg.ToolsetBounds[name]; ok && b.Max > 0 {
		return b.Max
	}
	return p.cfg.MaxTotal
}

func (p *Planner) computeTargets(toolsets []string, demand map[string]int, totalDemand int, totalDemandFloat float64) map[string]int {
	targets := make(map[string]int, len(toolsets))
	if len(toolsets) == 0 {
		return targets
	}

	// Start from per-toolset minimums.
	assigned := 0
	for _, name := range toolsets {
		m := p.toolsetMin(name)
		targets[name] = m
		assigned += m
	}

	// Desired total pool size stays within [MinTotal, MaxTotal].
	desiredTotal := p.cfg.MinTotal
	if totalDemand > desiredTotal {
		desiredTotal = totalDemand
	}
	if desiredTotal > p.cfg.MaxTotal {
		desiredTotal = p.cfg.MaxTotal
	}
	if assigned >= desiredTotal {
		return targets
	}

	remaining := desiredTotal - assigned
	if totalDemand == 0 {
		// No demand: hold existing warm pods up to MinTotal budget, deterministically.
		for _, name := range toolsets {
			if remaining == 0 {
				break
			}
			headroom := p.toolsetMax(name) - targets[name]
			if headroom <= 0 {
				continue
			}
			want := p.current[name] - targets[name]
			if want <= 0 {
				continue
			}
			take := min(want, headroom, remaining)
			targets[name] += take
			remaining -= take
		}
		// If still under MinTotal, distribute evenly in sorted toolset order.
		for remaining > 0 {
			progressed := false
			for _, name := range toolsets {
				if remaining == 0 {
					break
				}
				if targets[name] < p.toolsetMax(name) {
					targets[name]++
					remaining--
					progressed = true
				}
			}
			if !progressed {
				break
			}
		}
		return targets
	}

	// Proportional largest-remainder allocation with lexicographical tie-breaking.
	type remEntry struct {
		name string
		rem  float64
	}
	var rems []remEntry
	floorAdded := 0
	for _, name := range toolsets {
		d := demand[name]
		if d == 0 {
			continue
		}
		exact := float64(remaining) * (float64(d) / totalDemandFloat)
		floor := int(math.Floor(exact))
		headroom := p.toolsetMax(name) - targets[name]
		if floor > headroom {
			floor = headroom
		}
		targets[name] += floor
		floorAdded += floor
		rems = append(rems, remEntry{
			name: name,
			rem:  exact - float64(floor),
		})
	}
	left := remaining - floorAdded
	sort.Slice(rems, func(i, j int) bool {
		if rems[i].rem != rems[j].rem {
			return rems[i].rem > rems[j].rem
		}
		return rems[i].name < rems[j].name
	})
	for left > 0 && len(rems) > 0 {
		progressed := false
		for _, r := range rems {
			if left == 0 {
				break
			}
			if targets[r.name] < p.toolsetMax(r.name) {
				targets[r.name]++
				left--
				progressed = true
			}
		}
		if !progressed {
			break
		}
	}

	// If capped toolsets left unallocated capacity, allocate to zero-demand
	// toolsets ONLY up to MinTotal (never up to MaxTotal).
	totalAssigned := 0
	for _, name := range toolsets {
		totalAssigned += targets[name]
	}
	needForMinTotal := p.cfg.MinTotal - totalAssigned
	for needForMinTotal > 0 {
		progressed := false
		for _, name := range toolsets {
			if needForMinTotal == 0 {
				break
			}
			if targets[name] < p.toolsetMax(name) {
				targets[name]++
				needForMinTotal--
				progressed = true
			}
		}
		if !progressed {
			break
		}
	}
	return targets
}

func (p *Planner) enforcePoolBounds(
	toolsets []string,
	demand map[string]int,
	targets map[string]int,
	cooldownActive map[string]bool,
	reasons map[string]string,
) map[string]int {
	// First enforce hard per-toolset [Min, Max] bounds even when holds applied.
	total := 0
	for _, name := range toolsets {
		minB := p.toolsetMin(name)
		maxB := p.toolsetMax(name)
		if targets[name] < minB {
			targets[name] = minB
			reasons[name] = "toolset_min_bound"
		} else if targets[name] > maxB {
			targets[name] = maxB
			reasons[name] = "toolset_max_bound"
		}
		total += targets[name]
	}

	// Trim excess above MaxTotal in deterministic priority tiers:
	//   1. New scale-ups (target > current), trimmed down to max(current, min)
	//   2. Non-cooldown-protected toolsets, trimmed down to min
	//   3. Cooldown-protected toolsets (last resort), trimmed down to min
	// Within each tier, trim lowest-demand first with lexicographical tie-break.
	if total > p.cfg.MaxTotal {
		order := make([]string, len(toolsets))
		copy(order, toolsets)
		sort.Slice(order, func(i, j int) bool {
			if demand[order[i]] != demand[order[j]] {
				return demand[order[i]] < demand[order[j]]
			}
			return order[i] < order[j]
		})

		trimTier := func(eligible func(name string) bool, floorFn func(name string) int) {
			for total > p.cfg.MaxTotal {
				progressed := false
				for _, name := range order {
					if total <= p.cfg.MaxTotal {
						break
					}
					if !eligible(name) {
						continue
					}
					floor := floorFn(name)
					if targets[name] > floor {
						targets[name]--
						total--
						reasons[name] = "pool_max_reclaim"
						progressed = true
					}
				}
				if !progressed {
					break
				}
			}
		}

		// Tier 1: trim new scale-ups first before touching existing or cooldown-protected pods.
		trimTier(
			func(name string) bool { return targets[name] > p.current[name] },
			func(name string) int { return max(p.current[name], p.toolsetMin(name)) },
		)
		// Tier 2: trim non-cooldown-protected toolsets.
		trimTier(
			func(name string) bool { return !cooldownActive[name] },
			func(name string) int { return p.toolsetMin(name) },
		)
		// Tier 3: last resort, trim cooldown-protected toolsets.
		trimTier(
			func(name string) bool { return cooldownActive[name] },
			func(name string) int { return p.toolsetMin(name) },
		)
	}

	// Top up below MinTotal on highest-demand toolsets first (lexicographical tie-break).
	if total < p.cfg.MinTotal {
		order := make([]string, len(toolsets))
		copy(order, toolsets)
		sort.Slice(order, func(i, j int) bool {
			if demand[order[i]] != demand[order[j]] {
				return demand[order[i]] > demand[order[j]]
			}
			return order[i] < order[j]
		})
		for total < p.cfg.MinTotal {
			progressed := false
			for _, name := range order {
				if total >= p.cfg.MinTotal {
					break
				}
				if targets[name] < p.toolsetMax(name) {
					targets[name]++
					total++
					reasons[name] = "pool_min_scale_up"
					progressed = true
				}
			}
			if !progressed {
				break
			}
		}
	}
	return targets
}
