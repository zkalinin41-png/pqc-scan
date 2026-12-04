package model

import "testing"

func TestScore(t *testing.T) {
	if Score(nil) != 100 {
		t.Fatal("empty should be 100")
	}
	one := []Finding{{Severity: High}}
	if s := Score(one); s != 78 {
		t.Errorf("one high = %d", s)
	}
	var many []Finding
	for i := 0; i < 500; i++ {
		many = append(many, Finding{Severity: Low})
	}
	if s := Score(many); s < 85 {
		t.Errorf("500 lows should not floor the score, got %d", s)
	}
	if s := Score([]Finding{{Severity: High, Test: true}}); s <= 78 {
		t.Errorf("test findings should weigh less, got %d", s)
	}
	if Grade(95) != "A" || Grade(10) != "F" || Verdict(95) != "QUANTUM-READY" {
		t.Error("grade/verdict mapping")
	}
}

func TestCriticalCeiling(t *testing.T) {
	if s := Score([]Finding{{Severity: Critical}}); Grade(s) != "F" {
		t.Errorf("one production critical must be F, got %d", s)
	}
	if s := Score([]Finding{{Severity: Critical, Test: true, RuleID: "key-private-committed"}}); s >= 90 {
		t.Errorf("fixture private key must not reach A, got %d", s)
	}
}
