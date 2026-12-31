// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

package latin

import "testing"

func TestFrom(t *testing.T) {
	for in, want := range map[string]string{"Щоденний Звіт": "shchodennyi zvit", "Об’єкт": "obiekt", "plan-1": "plan-1", "и\u0306": "i"} {
		if got := From(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}
