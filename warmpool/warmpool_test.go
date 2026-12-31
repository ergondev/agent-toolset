package warmpool

import (
	"errors"
	"math"
	"testing"
	"time"
)

func actionByToolset(plan ShiftPlan, name string) (PoolAction, bool) {
	for _, a := range plan.Actions {
		if a.Toolset == name {
			return a, true
		}
	}
	return PoolAction{}, false
}

func TestPlannerSlidingWindowAndBounds(t *testing.T) {
	base := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	p, err := NewPlanner(Config{
		Window:   10 * time.Minute,
		MinTotal: 2,
		MaxTotal: 6,
	}, map[string]int{
		"alpha": 2,
		"beta":  2,
	})
	if err != nil {
		t.Fatalf("NewPlanner failed: %v", err)
	}

	// Old demand outside the sliding window must expire.
	_ = p.RecordWeight("alpha", 10, base.Add(-15*time.Minute))
	// Current window demand heavily favors beta.
	_ = p.RecordWeight("beta", 6, base.Add(-2*time.Minute))
	_ = p.RecordWeight("gamma", 2, base.Add(-1*time.Minute))

	demand := p.Demand(base)
	if demand["alpha"] != 0 || demand["beta"] != 6 || demand["gamma"] != 2 {
		t.Fatalf("unexpected sliding-window demand: %+v", demand)
	}

	plan := p.Plan(base)
	if plan.TotalTarget < 2 || plan.TotalTarget > 6 {
		t.Fatalf("TotalTarget %d out of bounds [2, 6]", plan.TotalTarget)
	}
	if plan.TotalTarget != 6 {
		t.Fatalf("expected TotalTarget=6 (capped by MaxTotal), got %d", plan.TotalTarget)
	}

	alpha, ok := actionByToolset(plan, "alpha")
	if !ok || alpha.Action != ActionDrainAndReclaim || alpha.Target != 0 {
		t.Fatalf("expected alpha drain_and_reclaim -> 0, got %+v", alpha)
	}
	beta, ok := actionByToolset(plan, "beta")
	if !ok || beta.Action != ActionScaleUp || beta.Target < 4 {
		t.Fatalf("expected beta scale_up >= 4, got %+v", beta)
	}
	gamma, ok := actionByToolset(plan, "gamma")
	if !ok || gamma.Action != ActionScaleUp || gamma.Target < 1 {
		t.Fatalf("expected gamma scale_up >= 1, got %+v", gamma)
	}
}

func TestPlannerDeterminismTieBreak(t *testing.T) {
	base := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	makePlan := func() ShiftPlan {
		p, err := NewPlanner(Config{
			Window:   5 * time.Minute,
			MinTotal: 1,
			MaxTotal: 4,
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = p.RecordWeight("zeta", 1, base)
		_ = p.RecordWeight("alpha", 1, base)
		_ = p.RecordWeight("mid", 1, base)
		return p.Plan(base)
	}

	first := makePlan()
	second := makePlan()
	if len(first.Actions) != len(second.Actions) {
		t.Fatalf("action count mismatch: %d vs %d", len(first.Actions), len(second.Actions))
	}
	for i := range first.Actions {
		if first.Actions[i] != second.Actions[i] {
			t.Fatalf("non-deterministic action at %d: %+v vs %+v", i, first.Actions[i], second.Actions[i])
		}
	}
	// With 3 equal-demand toolsets and 3 total pods, each gets 1 deterministically.
	for _, a := range first.Actions {
		if a.Target != 1 {
			t.Fatalf("expected target=1 for %s, got %+v", a.Toolset, a)
		}
	}
}

func TestPlannerCooldownAndHysteresis(t *testing.T) {
	base := time.Date(2026, 12, 31, 14, 0, 0, 0, time.UTC)
	p, err := NewPlanner(Config{
		Window:          10 * time.Minute,
		MinTotal:        2,
		MaxTotal:        20,
		Cooldown:        5 * time.Minute,
		HysteresisRatio: 0.25,
	}, map[string]int{
		"a": 10,
		"b": 10,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Small fluctuation (11 vs 9 -> 10% change < 25% hysteresis) must be held.
	_ = p.RecordWeight("a", 11, base)
	_ = p.RecordWeight("b", 9, base)
	pNoise := p.Plan(base)
	for _, act := range pNoise.Actions {
		if act.Action != ActionHold || act.Reason != "hysteresis_hold" {
			t.Fatalf("expected hysteresis_hold for %s, got %+v", act.Toolset, act)
		}
	}

	// Strong shift triggers scale_up / drain_and_reclaim.
	t1 := base.Add(1 * time.Minute)
	_ = p.RecordWeight("a", 200, t1)
	pShift := p.Plan(t1)
	if len(pShift.ScalingUp) == 0 || len(pShift.Draining) == 0 {
		t.Fatalf("expected shift actions, got scalingUp=%v draining=%v", pShift.ScalingUp, pShift.Draining)
	}
	if err := p.Apply(pShift); err != nil {
		t.Fatalf("Apply failed: %v", err)
	}

	// Immediately flipping demand back within cooldown must be blocked.
	t2 := t1.Add(2 * time.Minute)
	_ = p.RecordWeight("b", 1000, t2)
	pCooldown := p.Plan(t2)
	if len(pCooldown.ScalingUp) != 0 || len(pCooldown.Draining) != 0 {
		t.Fatalf("expected cooldown to prevent thrashing, got %+v", pCooldown.Actions)
	}
	for _, act := range pCooldown.Actions {
		if act.Reason == "cooldown_active" && !act.CooldownActive {
			t.Fatalf("expected CooldownActive=true for %+v", act)
		}
	}

	// After cooldown expires, shifting proceeds.
	t3 := t1.Add(6 * time.Minute)
	pAfter := p.Plan(t3)
	if len(pAfter.ScalingUp) == 0 || len(pAfter.Draining) == 0 {
		t.Fatalf("expected shift after cooldown expiry, got %+v", pAfter.Actions)
	}
}

func TestPlannerHysteresisProportionalAndSingleToolset(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)

	// Equal-demand 10x growth must scale up even though demand shares stay 50/50.
	p, err := NewPlanner(Config{
		Window:          time.Hour,
		MinTotal:        2,
		MaxTotal:        20,
		HysteresisRatio: 0.25,
	}, map[string]int{"a": 1, "b": 1})
	if err != nil {
		t.Fatal(err)
	}
	_ = p.RecordWeight("a", 10, t0)
	_ = p.RecordWeight("b", 10, t0)
	plan := p.Plan(t0)
	if plan.TotalTarget != 20 {
		t.Fatalf("expected equal-demand 10x growth to scale to 20, got %d (%+v)", plan.TotalTarget, plan.Actions)
	}

	// Single toolset must scale up even though share is always 100%.
	pSingle, err := NewPlanner(Config{
		Window:          time.Hour,
		MinTotal:        1,
		MaxTotal:        20,
		HysteresisRatio: 0.01,
	}, map[string]int{"a": 1})
	if err != nil {
		t.Fatal(err)
	}
	_ = pSingle.RecordWeight("a", 1000, t0)
	planSingle := pSingle.Plan(t0)
	if planSingle.TotalTarget != 20 {
		t.Fatalf("expected single toolset to scale to 20, got %d (%+v)", planSingle.TotalTarget, planSingle.Actions)
	}
}

func TestPlannerPerToolsetBoundsEnforcedAfterHolds(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	cfg := Config{
		Window:          time.Hour,
		MinTotal:        0,
		MaxTotal:        20,
		HysteresisRatio: 0.25,
		ToolsetBounds: map[string]ToolsetBounds{
			"a": {Min: 0, Max: 3},
			"b": {Min: 2, Max: 0},
		},
	}
	p, err := NewPlanner(cfg, map[string]int{"a": 8, "b": 1, "c": 7})
	if err != nil {
		t.Fatal(err)
	}
	_ = p.RecordWeight("a", 10, t0)
	_ = p.RecordWeight("c", 10, t0)
	plan := p.Plan(t0)
	actA, _ := actionByToolset(plan, "a")
	actB, _ := actionByToolset(plan, "b")
	if actA.Target > 3 {
		t.Fatalf("a exceeded Max=3 after hysteresis hold: %+v", actA)
	}
	if actB.Target < 2 {
		t.Fatalf("b fell below Min=2 after hysteresis hold: %+v", actB)
	}

	// Same check with MinDelta=3.
	cfg.HysteresisRatio = 0
	cfg.MinDelta = 3
	p2, err := NewPlanner(cfg, map[string]int{"a": 5, "b": 0})
	if err != nil {
		t.Fatal(err)
	}
	_ = p2.RecordWeight("a", 3, t0)
	plan2 := p2.Plan(t0)
	actA2, _ := actionByToolset(plan2, "a")
	actB2, _ := actionByToolset(plan2, "b")
	if actA2.Target > 3 {
		t.Fatalf("a exceeded Max=3 under MinDelta=3: %+v", actA2)
	}
	if actB2.Target < 2 {
		t.Fatalf("b fell below Min=2 under MinDelta=3: %+v", actB2)
	}
}

func TestPlannerMaxTotalTrimPreservesCooldown(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	cfg := Config{
		Window:   time.Minute,
		MinTotal: 0,
		MaxTotal: 6,
		Cooldown: time.Hour,
	}
	p, err := NewPlanner(cfg, map[string]int{"a": 0, "b": 3})
	if err != nil {
		t.Fatal(err)
	}
	_ = p.RecordWeight("a", 3, t0)
	_ = p.RecordWeight("b", 3, t0)
	s0 := p.Plan(t0)
	if err := p.Apply(s0); err != nil {
		t.Fatal(err)
	}

	// 5m later, a is in 1h cooldown at 3 pods; c demands 6 pods.
	// Enforcing MaxTotal=6 must trim c's new scale-up before touching cooldown-protected a.
	t1 := t0.Add(5 * time.Minute)
	_ = p.RecordWeight("c", 6, t1)
	s1 := p.Plan(t1)
	if s1.TotalTarget > 6 {
		t.Fatalf("TotalTarget exceeded MaxTotal=6: %d", s1.TotalTarget)
	}
	actA, _ := actionByToolset(s1, "a")
	actC, _ := actionByToolset(s1, "c")
	if actA.Target != 3 || !actA.CooldownActive {
		t.Fatalf("cooldown-protected toolset a was trimmed prematurely: %+v", actA)
	}
	if actC.Target != 3 {
		t.Fatalf("expected new scale-up c to be trimmed to 3, got %+v", actC)
	}
}

func TestPlannerZeroDemandOnlyAllocatedUpToMinTotal(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	p, err := NewPlanner(Config{
		Window:   time.Hour,
		MinTotal: 0,
		MaxTotal: 10,
		ToolsetBounds: map[string]ToolsetBounds{
			"hot":  {Min: 0, Max: 1},
			"cold": {},
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = p.RecordWeight("hot", 100, t0)
	plan := p.Plan(t0)
	actHot, _ := actionByToolset(plan, "hot")
	actCold, _ := actionByToolset(plan, "cold")
	if actHot.Target != 1 {
		t.Fatalf("expected hot target=1, got %+v", actHot)
	}
	if actCold.Target != 0 {
		t.Fatalf("zero-demand cold toolset must not receive spare capacity above MinTotal=0, got %+v", actCold)
	}

	// With MinTotal=3, cold should receive only the 2 pods needed to satisfy MinTotal (not 9).
	pMin, err := NewPlanner(Config{
		Window:   time.Hour,
		MinTotal: 3,
		MaxTotal: 10,
		ToolsetBounds: map[string]ToolsetBounds{
			"hot":  {Min: 0, Max: 1},
			"cold": {},
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = pMin.RecordWeight("hot", 100, t0)
	planMin := pMin.Plan(t0)
	actColdMin, _ := actionByToolset(planMin, "cold")
	if planMin.TotalTarget != 3 || actColdMin.Target != 2 {
		t.Fatalf("expected cold=2 to satisfy MinTotal=3, got total=%d cold=%+v", planMin.TotalTarget, actColdMin)
	}
}

func TestPlannerWeightOverflowSafe(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	p, err := NewPlanner(Config{
		Window:   time.Hour,
		MinTotal: 4,
		MaxTotal: 10,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = p.RecordWeight("a", math.MaxInt, t0)
	_ = p.RecordWeight("a", math.MaxInt, t0)
	_ = p.RecordWeight("b", 10, t0)
	plan := p.Plan(t0)
	if plan.TotalTarget < 4 || plan.TotalTarget > 10 {
		t.Fatalf("overflow produced out-of-bounds TotalTarget=%d", plan.TotalTarget)
	}
	for _, act := range plan.Actions {
		if act.Target < 0 || act.Demand < 0 {
			t.Fatalf("overflow produced negative target/demand: %+v", act)
		}
	}
	actA, _ := actionByToolset(plan, "a")
	if actA.Target != 10 {
		t.Fatalf("expected dominant saturated toolset a to get 10, got %+v", actA)
	}
}

func TestPlannerStalePlanApplyRejected(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	p, err := NewPlanner(Config{
		Window:   time.Minute,
		MinTotal: 0,
		MaxTotal: 10,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = p.RecordWeight("a", 2, t0)
	s1 := p.Plan(t0)
	_ = p.RecordWeight("a", 6, t0)
	s2 := p.Plan(t0.Add(time.Second))

	if err := p.Apply(s2); err != nil {
		t.Fatalf("applying newer plan s2 failed: %v", err)
	}
	if err := p.Apply(s1); !errors.Is(err, ErrStalePlan) {
		t.Fatalf("expected ErrStalePlan when applying older plan s1, got %v", err)
	}
	if err := p.Apply(s2); !errors.Is(err, ErrStalePlan) {
		t.Fatalf("expected ErrStalePlan when re-applying s2, got %v", err)
	}
	if err := p.Apply(ShiftPlan{}); !errors.Is(err, ErrStalePlan) {
		t.Fatalf("expected ErrStalePlan for zero-generation plan, got %v", err)
	}
	if cur := p.Current(); cur["a"] != s2.TotalTarget {
		t.Fatalf("stale apply mutated state: got %v want a=%d", cur, s2.TotalTarget)
	}
}

func TestPlannerApplyRejectsForgedNegativeAndOverlappingPlans(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	cfg := Config{
		Window:   10 * time.Minute,
		MinTotal: 1,
		MaxTotal: 6,
		Cooldown: 5 * time.Minute,
		ToolsetBounds: map[string]ToolsetBounds{
			"a": {Min: 0, Max: 4},
			"b": {Min: 0, Max: 4},
		},
	}
	p, err := NewPlanner(cfg, map[string]int{"a": 1, "b": 1})
	if err != nil {
		t.Fatal(err)
	}
	_ = p.RecordWeight("a", 4, t0)
	validPlan := p.Plan(t0)

	// 1. Forged plan not issued by this planner (never called Plan for gen 99).
	forged := ShiftPlan{
		PlanID:      "plan-forged",
		Generation:  99,
		Timestamp:   t0,
		TotalTarget: 2,
		Actions: []PoolAction{
			{Toolset: "a", Action: ActionScaleUp, Current: 1, Target: 2, Delta: 1},
		},
	}
	if err := p.Apply(forged); !errors.Is(err, ErrInvalidPlan) {
		t.Fatalf("expected ErrInvalidPlan for forged plan, got %v", err)
	}

	// 2. Plan issued by a DIFFERENT Planner instance with identical config & demand.
	other, err := NewPlanner(cfg, map[string]int{"a": 1, "b": 1})
	if err != nil {
		t.Fatal(err)
	}
	_ = other.RecordWeight("a", 4, t0)
	otherPlan := other.Plan(t0)
	if err := p.Apply(otherPlan); !errors.Is(err, ErrInvalidPlan) {
		t.Fatalf("expected ErrInvalidPlan for plan from another planner, got %v", err)
	}

	// 3. Mutated plan with negative target count.
	negPlan := validPlan
	negPlan.Actions = append([]PoolAction(nil), validPlan.Actions...)
	negPlan.Actions[0].Target = -2
	if err := p.Apply(negPlan); !errors.Is(err, ErrInvalidPlan) {
		t.Fatalf("expected ErrInvalidPlan for negative target, got %v", err)
	}

	// 4. Mutated plan exceeding per-toolset or pool MaxTotal bounds.
	oobPlan := validPlan
	oobPlan.Actions = append([]PoolAction(nil), validPlan.Actions...)
	oobPlan.Actions[0].Target = 10
	oobPlan.TotalTarget = 10
	if err := p.Apply(oobPlan); !errors.Is(err, ErrInvalidPlan) {
		t.Fatalf("expected ErrInvalidPlan for out-of-bounds target, got %v", err)
	}

	// 5. Mutated plan within bounds (e.g. changing Action to ActionHold to bypass cooldown).
	tampered := validPlan
	tampered.Actions = append([]PoolAction(nil), validPlan.Actions...)
	tampered.Actions[0].Action = ActionHold
	if err := p.Apply(tampered); !errors.Is(err, ErrInvalidPlan) {
		t.Fatalf("expected ErrInvalidPlan for tampered action on issued plan, got %v", err)
	}

	// 6. Overlapping plans: issuing s2 supersedes s1, so applying s1 is rejected.
	_ = p.RecordWeight("b", 4, t0.Add(time.Minute))
	s2 := p.Plan(t0.Add(time.Minute))
	if err := p.Apply(validPlan); !errors.Is(err, ErrStalePlan) {
		t.Fatalf("expected ErrStalePlan for superseded overlapping plan, got %v", err)
	}

	// Applying the latest valid plan s2 succeeds.
	if err := p.Apply(s2); err != nil {
		t.Fatalf("expected latest valid plan s2 to apply cleanly, got %v", err)
	}
	// Re-applying s2 or any plan for gen 2 fails closed.
	if err := p.Apply(s2); !errors.Is(err, ErrStalePlan) {
		t.Fatalf("expected ErrStalePlan on duplicate apply of s2, got %v", err)
	}
}

func TestPlannerConfigValidationEdgeCases(t *testing.T) {
	badConfigs := []struct {
		name string
		cfg  Config
	}{
		{
			name: "NaN hysteresis ratio",
			cfg:  Config{Window: time.Second, HysteresisRatio: math.NaN()},
		},
		{
			name: "+Inf hysteresis ratio",
			cfg:  Config{Window: time.Second, HysteresisRatio: math.Inf(1)},
		},
		{
			name: "-Inf hysteresis ratio",
			cfg:  Config{Window: time.Second, HysteresisRatio: math.Inf(-1)},
		},
		{
			name: "negative Max bound",
			cfg: Config{
				Window:        time.Second,
				MaxTotal:      3,
				ToolsetBounds: map[string]ToolsetBounds{"a": {Min: 0, Max: -1}},
			},
		},
		{
			name: "unreachable MinTotal",
			cfg: Config{
				Window:        time.Second,
				MinTotal:      5,
				MaxTotal:      9,
				ToolsetBounds: map[string]ToolsetBounds{"a": {Min: 0, Max: 1}},
			},
		},
	}

	for _, tc := range badConfigs {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.cfg.Validate(); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}
}
