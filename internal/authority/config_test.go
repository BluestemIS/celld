package authority

import "testing"

func TestLegacyAndExplicit(t *testing.T) {
	for _, m := range Modes() {
		if got, err := Parse([]byte("host: x\nother: true\nauthority: {mode: " + string(m) + "}")); err != nil || got != m {
			t.Fatal(got, err)
		}
	}
	if got, err := Parse([]byte("host: legacy")); err != nil || got != Observe {
		t.Fatal(got, err)
	}
}
func TestInvalid(t *testing.T) {
	for _, s := range []string{"null", "{}", "[]", "{mode: null}", "{mode: on}", "{mode: enforce, extra: true}", "{mode: enforce, mode: observe}", "{mode: observe}\nauthority: {mode: enforce}", "{mode: enforce}\n---\nhost: legacy", "{mode: enforce}\n<<: {authority: {mode: observe}}"} {
		if _, err := Parse([]byte("authority: " + s)); err == nil {
			t.Errorf("accepted %s", s)
		}
	}
}
