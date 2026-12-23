package rules

import "testing"

func TestParseSeverity(t *testing.T) {
	tests := []struct {
		input   string
		want    Severity
		wantErr bool
	}{
		{"error", SeverityError, false},
		{"WARNING", SeverityWarning, false},
		{" Info ", SeverityInfo, false},
		{"critical", "", true},
		{"", "", true},
	}

	for _, tc := range tests {
		got, err := ParseSeverity(tc.input)
		if (err != nil) != tc.wantErr {
			t.Errorf("ParseSeverity(%q) error = %v, wantErr %v", tc.input, err, tc.wantErr)
			continue
		}
		if got != tc.want {
			t.Errorf("ParseSeverity(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
}

func TestSeverityRank(t *testing.T) {
	if SeverityError.Rank() <= SeverityWarning.Rank() || SeverityWarning.Rank() <= SeverityInfo.Rank() {
		t.Fatalf("unexpected severity ranking: error=%d warning=%d info=%d",
			SeverityError.Rank(), SeverityWarning.Rank(), SeverityInfo.Rank())
	}
}
