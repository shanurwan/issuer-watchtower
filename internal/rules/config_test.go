package rules

import "testing"

func TestExampleConfigLoads(t *testing.T) {
	c, err := LoadConfig("../../config/watch.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Tokens) != 2 || c.Confirmations != 12 || len(c.Roles) != 4 || len(c.Fixed) != 3 {
		t.Fatalf("unexpected config: %d tokens, %d confirmations, %d role kinds, %d fixed kinds",
			len(c.Tokens), c.Confirmations, len(c.Roles), len(c.Fixed))
	}
}
