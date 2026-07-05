package bdu

import (
	"encoding/xml"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// сырые XML-структуры под схему официальной выгрузки vulxml.xml.
type xmlVul struct {
	Identifier   string          `xml:"identifier"`
	Name         string          `xml:"name"`
	Description  string          `xml:"description"`
	Software     []xmlSoft       `xml:"vulnerable_software>soft"`
	CWEs         []xmlCWE        `xml:"cwes>cwe"`
	IdentifyDate string          `xml:"identify_date"`
	PublishDate  string          `xml:"publication_date"`
	LastUpdate   string          `xml:"last_upd_date"`
	CVSS         []xmlCVSS       `xml:"cvss>vector"`
	Severity     string          `xml:"severity"`
	Sources      string          `xml:"sources"`
	Identifiers  []xmlIdentifier `xml:"identifiers>identifier"`
}

type xmlSoft struct {
	Name     string `xml:"name"`
	Vendor   string `xml:"vendor"`
	Version  string `xml:"version"`
	Platform string `xml:"platform"`
}

type xmlCWE struct {
	Identifier string `xml:"identifier"`
}

type xmlCVSS struct {
	Score  string `xml:"score,attr"`
	Vector string `xml:",chardata"`
}

type xmlIdentifier struct {
	Type  string `xml:"type,attr"`
	Value string `xml:",chardata"`
}

// Stats — агрегированная статистика по разобранной выгрузке.
type Stats struct {
	Total    int            `json:"total"`
	WithCVE  int            `json:"with_cve"`
	ByLevel  map[string]int `json:"by_level"`
	WithCVSS int            `json:"with_cvss"`
}

func newStats() *Stats {
	return &Stats{ByLevel: map[string]int{}}
}

func (s *Stats) observe(e Entry) {
	s.Total++
	if len(e.CVEs) > 0 {
		s.WithCVE++
	}
	if e.CVSS2Score > 0 {
		s.WithCVSS++
	}
	s.ByLevel[e.SeverityLevel]++
}

// Parse стримингово разбирает vulxml.xml из r и вызывает fn для каждой
// нормализованной записи. Весь документ (~560 МБ) в память не загружается.
//
// Ошибка из fn прерывает разбор и возвращается наружу.
func Parse(r io.Reader, fn func(Entry) error) (Stats, error) {
	dec := xml.NewDecoder(r)
	// TODO(фаза A): windows-1251 через golang.org/x/text/encoding/charmap,
	// если ФСТЭК вернётся к этой кодировке. Текущий дамп — UTF-8.
	stats := newStats()
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return *stats, fmt.Errorf("чтение токена XML: %w", err)
		}
		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != "vul" {
			continue
		}
		var v xmlVul
		if err := dec.DecodeElement(&v, &se); err != nil {
			return *stats, fmt.Errorf("разбор <vul>: %w", err)
		}
		e := v.normalize()
		stats.observe(e)
		if err := fn(e); err != nil {
			return *stats, err
		}
	}
	return *stats, nil
}

func (v xmlVul) normalize() Entry {
	e := Entry{
		ID:           strings.TrimSpace(v.Identifier),
		Name:         strings.TrimSpace(v.Name),
		Description:  strings.TrimSpace(v.Description),
		SeverityText: strings.TrimSpace(v.Severity),
		IdentifyDate: normalizeDate(v.IdentifyDate),
		PublishDate:  normalizeDate(v.PublishDate),
		LastUpdate:   normalizeDate(v.LastUpdate),
		Sources:      splitSources(v.Sources),
	}

	// CVE / прочие идентификаторы.
	seenCVE := map[string]bool{}
	for _, id := range v.Identifiers {
		if !strings.EqualFold(id.Type, "CVE") {
			continue
		}
		cve := strings.ToUpper(strings.TrimSpace(id.Value))
		if cve == "" || seenCVE[cve] {
			continue
		}
		seenCVE[cve] = true
		e.CVEs = append(e.CVEs, cve)
	}

	// CWE.
	for _, c := range v.CWEs {
		if id := strings.TrimSpace(c.Identifier); id != "" {
			e.CWEs = append(e.CWEs, id)
		}
	}

	// CVSS 2.0 — берём первый вектор.
	if len(v.CVSS) > 0 {
		e.CVSS2Vector = strings.TrimSpace(v.CVSS[0].Vector)
		if f, err := strconv.ParseFloat(strings.TrimSpace(v.CVSS[0].Score), 64); err == nil {
			e.CVSS2Score = f
		}
	}

	e.SeverityLevel = NormalizeSeverity(e.SeverityText, e.CVSS2Score)

	// Уязвимый софт.
	for _, s := range v.Software {
		sw := Software{
			Vendor:   strings.TrimSpace(s.Vendor),
			Name:     strings.TrimSpace(s.Name),
			Version:  strings.TrimSpace(s.Version),
			Platform: strings.TrimSpace(s.Platform),
		}
		if sw != (Software{}) {
			e.Software = append(e.Software, sw)
		}
	}

	return e
}

// normalizeDate преобразует дату ФСТЭК "dd.mm.yyyy" в ISO "yyyy-mm-dd".
// При неудаче возвращает пустую строку.
func normalizeDate(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	t, err := time.Parse("02.01.2006", s)
	if err != nil {
		return ""
	}
	return t.Format("2006-01-02")
}

// splitSources разбивает блок <sources> на отдельные URL.
func splitSources(s string) []string {
	fields := strings.Fields(s)
	var out []string
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if f != "" {
			out = append(out, f)
		}
	}
	return out
}
