package bdu

import "strings"

// Уровни опасности, нормализованные к градации Trivy.
const (
	SeverityCritical = "CRITICAL"
	SeverityHigh     = "HIGH"
	SeverityMedium   = "MEDIUM"
	SeverityLow      = "LOW"
	SeverityUnknown  = "UNKNOWN"
)

// NormalizeSeverity приводит текст уровня опасности ФСТЭК
// («Критический уровень опасности …») к градации Trivy.
// Если по тексту определить не удалось, используется CVSS 2.0 score.
func NormalizeSeverity(text string, cvss2Score float64) string {
	s := strings.ToLower(text)
	switch {
	case strings.Contains(s, "критическ"):
		return SeverityCritical
	case strings.Contains(s, "высок"):
		return SeverityHigh
	case strings.Contains(s, "средн"):
		return SeverityMedium
	case strings.Contains(s, "низк"):
		return SeverityLow
	}
	return severityFromCVSS2(cvss2Score)
}

// severityFromCVSS2 — запасной вариант по шкале CVSS 2.0 (NVD):
// 0.0–3.9 Low, 4.0–6.9 Medium, 7.0–10.0 High. Критического уровня в CVSS 2.0 нет.
func severityFromCVSS2(score float64) string {
	switch {
	case score >= 7.0:
		return SeverityHigh
	case score >= 4.0:
		return SeverityMedium
	case score > 0:
		return SeverityLow
	}
	return SeverityUnknown
}
