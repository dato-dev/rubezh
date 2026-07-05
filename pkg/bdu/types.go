package bdu

// Entry — нормализованная запись БДУ ФСТЭК, готовая к сериализации в JSON и
// последующей загрузке в trivy-db.
type Entry struct {
	// ID — идентификатор БДУ, например "BDU:2024-00001".
	ID string `json:"id"`
	// Name — краткое наименование уязвимости (русский текст ФСТЭК).
	Name string `json:"name,omitempty"`
	// Description — описание уязвимости.
	Description string `json:"description,omitempty"`

	// CVEs — перекрёстные ссылки на CVE (uppercase, без дубликатов).
	// Именно по ним идёт обогащение результатов Trivy на фазе A.
	CVEs []string `json:"cves,omitempty"`
	// CWEs — идентификаторы CWE, например "CWE-259".
	CWEs []string `json:"cwes,omitempty"`

	// CVSS2Vector — CVSS 2.0 вектор (в дампе ФСТЭК используется только 2.0).
	CVSS2Vector string `json:"cvss2_vector,omitempty"`
	// CVSS2Score — базовая оценка CVSS 2.0 (0..10); 0, если не распознана.
	CVSS2Score float64 `json:"cvss2_score,omitempty"`

	// SeverityText — исходный текст уровня опасности ФСТЭК.
	SeverityText string `json:"severity_text,omitempty"`
	// SeverityLevel — нормализованный уровень: CRITICAL/HIGH/MEDIUM/LOW/UNKNOWN.
	SeverityLevel string `json:"severity_level,omitempty"`

	// Software — уязвимый софт (сырой текст vendor/name/version).
	// На фазе A не используется для матчинга; задел под фазу B.
	Software []Software `json:"software,omitempty"`

	// Sources — внешние ссылки-источники (URL).
	Sources []string `json:"sources,omitempty"`

	// Даты в формате ISO (YYYY-MM-DD); пустая строка, если распознать не удалось.
	IdentifyDate string `json:"identify_date,omitempty"`
	PublishDate  string `json:"publish_date,omitempty"`
	LastUpdate   string `json:"last_update,omitempty"`
}

// Software — запись об уязвимом ПО. Версия в дампе ФСТЭК задана свободным
// текстом («от 6.4.0 до 6.4.10 включительно», «до 1.11»), без CPE.
type Software struct {
	Vendor   string `json:"vendor,omitempty"`
	Name     string `json:"name,omitempty"`
	Version  string `json:"version,omitempty"`
	Platform string `json:"platform,omitempty"`
}
