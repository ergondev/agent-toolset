// Package warmpool provides a deterministic sliding-window popularity tracker
// and warm-pod pool shift planner, plus per-session scoped token isolation and
// immediate revocation on pod reclamation, eviction, or session end.
package warmpool

import (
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
	// HysteresisRatio is the minimum fractional demand difference (0..1) required
	// to shift capacity away from an existing allocation when demand is non-zero.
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
	if c.HysteresisRatio < 0 || c.HysteresisRatio > 1 {
		return fmt.Errorf("hysteresisRatio (%v) must be within [0, 1]", c.HysteresisRatio)
	}
	sumMin := 0
	for name, b := range c.ToolsetBounds {
		if b.Min < 0 {
			return fmt.Errorf("toolset %q min bound must not be negative", name)
		}
		if b.Max > 0 && b.Max < b.Min {
			return fmt.Errorf("toolset %q max bound (%d) must be >= min bound (%d)", name, b.Max, b.Min)
		}
		sumMin += b.Min
	}
	if sumMin > c.MaxTotal {
		return fmt.Errorf("sum of toolset min bounds (%d) exceeds maxTotal (%d)", sumMin, c.MaxTotal)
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
	Timestamp    time.Time    `json:"timestamp"`
	WindowStart  time.Time    `json:"windowStart"`
	WindowEnd    time.Time    `json:"windowEnd"`
	TotalCurrent int          `json:"totalCurrent"`
	TotalTarget  int          `json:"totalTarget"`
	Actions      []PoolAction `json:"actions"`
	ScalingUp    []string     `json:"scalingUp,omitempty"`
	Draining     []string     `json:"draining,omitempty"`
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
	cfg          Config
	events       []demandEvent
	current      map[string]int
	lastShiftAt  map[string]time.Time
	knownToolset map[string]struct{}
}

// NewPlanner constructs a validated warm-pod popularity planner.
func NewPlanner(cfg Config, initial map[string]int) (*Planner, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	p := &Planner{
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

func (p *Planner) pruneLocked(windowStart, windowEnd time.Time) map[string]int {
	kept := p.events[:0]
	counts := make(map[string]int)
	for _, ev := range p.events {
		if ev.at.After(windowEnd) {
			kept = append(kept, ev)
			continue
		}
		if !ev.at.Before(windowStart) {
			counts[ev.toolset] += ev.weight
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
	for _, name := range toolsets {
		totalCurrent += p.current[name]
		totalDemand += demand[name]
	}

	rawTargets := p.computeTargets(toolsets, demand, totalDemand)
	minDelta := p.cfg.effectiveMinDelta()

	// Apply per-toolset cooldown and hysteresis.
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

		// Hysteresis check: avoid shifting small fractional differences when
		// total pool is already populated and demand is non-zero.
		if p.cfg.HysteresisRatio > 0 && totalCurrent > 0 && totalDemand > 0 {
			curShare := float64(cur) / float64(totalCurrent)
			demandShare := float64(demand[name]) / float64(totalDemand)
			if math.Abs(demandShare-curShare) < p.cfg.HysteresisRatio {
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

	// Enforce hard [MinTotal, MaxTotal] bounds after cooldown/hysteresis holds.
	finalTargets = p.enforcePoolBounds(toolsets, demand, finalTargets, reasons)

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

	return ShiftPlan{
		Timestamp:    now,
		WindowStart:  windowStart,
		WindowEnd:    now,
		TotalCurrent: totalCurrent,
		TotalTarget:  totalTarget,
		Actions:      actions,
		ScalingUp:    scalingUp,
		Draining:     draining,
	}
}

// Apply commits a ShiftPlan to the planner's current state and records shift
// timestamps for cooldown tracking.
func (p *Planner) Apply(plan ShiftPlan) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, act := range plan.Actions {
		p.knownToolset[act.Toolset] = struct{}{}
		p.current[act.Toolset] = act.Target
		if act.Action != ActionHold {
			p.lastShiftAt[act.Toolset] = plan.Timestamp
		}
	}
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

func (p *Planner) computeTargets(toolsets []string, demand map[string]int, totalDemand int) map[string]int {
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
		// No demand: hold existing warm pods up to remaining budget, deterministically.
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
		exact := float64(remaining) * float64(d) / float64(totalDemand)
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
	// If capped toolsets left unallocated capacity, fill remaining headroom in sorted order.
	for left > 0 {
		progressed := false
		for _, name := range toolsets {
			if left == 0 {
				break
			}
			if targets[name] < p.toolsetMax(name) {
				targets[name]++
				left--
				progressed = true
			}
		}
		if !progressed {
			break
		}
	}
	return targets
}

func (p *Planner) enforcePoolBounds(toolsets []string, demand map[string]int, targets map[string]int, reasons map[string]string) map[string]int {
	total := 0
	for _, name := range toolsets {
		total += targets[name]
	}

	// Trim excess above MaxTotal from lowest-demand toolsets first (lexicographical tie-break).
	if total > p.cfg.MaxTotal {
		order := make([]string, len(toolsets))
		copy(order, toolsets)
		sort.Slice(order, func(i, j int) bool {
			if demand[order[i]] != demand[order[j]] {
				return demand[order[i]] < demand[order[j]]
			}
			return order[i] < order[j]
		})
		for total > p.cfg.MaxTotal {
			progressed := false
			for _, name := range order {
				if total <= p.cfg.MaxTotal {
					break
				}
				if targets[name] > p.toolsetMin(name) {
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
