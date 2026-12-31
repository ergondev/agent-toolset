package warmpool

import (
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
		MaxTotal:        4,
		Cooldown:        5 * time.Minute,
		HysteresisRatio: 0.25,
	}, map[string]int{
		"a": 2,
		"b": 2,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Small fluctuation (55% vs 45% -> diff 0.05 < 0.25) should be held by hysteresis.
	_ = p.RecordWeight("a", 55, base)
	_ = p.RecordWeight("b", 45, base)
	pNoise := p.Plan(base)
	for _, act := range pNoise.Actions {
		if act.Action != ActionHold {
			t.Fatalf("expected hysteresis hold for %s, got %+v", act.Toolset, act)
		}
	}

	// Strong shift triggers scale_up / drain_and_reclaim.
	t1 := base.Add(1 * time.Minute)
	_ = p.RecordWeight("a", 200, t1)
	pShift := p.Plan(t1)
	if len(pShift.ScalingUp) == 0 || len(pShift.Draining) == 0 {
		t.Fatalf("expected shift actions, got scalingUp=%v draining=%v", pShift.ScalingUp, pShift.Draining)
	}
	p.Apply(pShift)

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
