package bdu

import "testing"

func TestNormalizeSeverity(t *testing.T) {
	tests := []struct {
		name  string
		text  string
		score float64
		want  string
	}{
		{"критический", "Критический уровень опасности (CVSS 2.0 = 10)", 10, SeverityCritical},
		{"высокий", "Высокий уровень опасности (CVSS 2.0 = 9,7)", 9.7, SeverityHigh},
		{"средний", "Средний уровень опасности", 5.0, SeverityMedium},
		{"низкий", "Низкий уровень опасности", 2.1, SeverityLow},
		{"многострочный берёт первый уровень", "Высокий уровень опасности\r\nВысокий уровень опасности CVSS 3.0", 8.3, SeverityHigh},
		{"пустой текст -> по CVSS high", "", 7.5, SeverityHigh},
		{"пустой текст -> по CVSS medium", "", 4.0, SeverityMedium},
		{"пустой текст -> по CVSS low", "", 1.0, SeverityLow},
		{"пусто и без score -> unknown", "", 0, SeverityUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := NormalizeSeverity(tt.text, tt.score); got != tt.want {
				t.Errorf("NormalizeSeverity(%q, %v) = %q, want %q", tt.text, tt.score, got, tt.want)
			}
		})
	}
}
