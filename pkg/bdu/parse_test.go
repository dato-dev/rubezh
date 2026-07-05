package bdu

import (
	"reflect"
	"strings"
	"testing"
)

const sampleXML = `<?xml version="1.0" encoding="utf-8"?>
<vulnerabilities>
  <vul>
    <identifier>BDU:2024-00001</identifier>
    <name>Тестовая уязвимость</name>
    <description>Описание</description>
    <vulnerable_software>
      <soft><name>FortiSwitch</name><vendor>Fortinet Inc.</vendor><version>от 6.4.0 до 6.4.10 включительно</version><platform>Не указана</platform></soft>
      <soft><name>FortiMail</name><vendor>Fortinet Inc.</vendor><version>7.0.0</version></soft>
    </vulnerable_software>
    <cwes><cwe><identifier>CWE-352</identifier><name>CSRF</name></cwe></cwes>
    <identify_date>12.12.2023</identify_date>
    <publication_date>02.01.2024</publication_date>
    <last_upd_date>02.01.2024</last_upd_date>
    <cvss><vector score="9.7">AV:N/AC:L/Au:N/C:C/I:P/A:C</vector></cvss>
    <severity>Высокий уровень опасности (базовая оценка CVSS 2.0 составляет 9,7)</severity>
    <sources>https://nvd.nist.gov/vuln/detail/CVE-2022-27488 https://fortiguard.com/psirt/FG-IR-22-038</sources>
    <identifiers>
      <identifier type="CVE" link="x">CVE-2022-27488</identifier>
      <identifier type="CVE" link="y">cve-2022-27488</identifier>
    </identifiers>
  </vul>
  <vul>
    <identifier>BDU:2020-00002</identifier>
    <name>Без CVE</name>
    <cvss><vector score="3.5">AV:N/AC:M/Au:S/C:N/I:P/A:N</vector></cvss>
    <severity>Низкий уровень опасности</severity>
  </vul>
</vulnerabilities>`

func TestParse(t *testing.T) {
	var got []Entry
	stats, err := Parse(strings.NewReader(sampleXML), func(e Entry) error {
		got = append(got, e)
		return nil
	})
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}

	if stats.Total != 2 || stats.WithCVE != 1 || stats.WithCVSS != 2 {
		t.Errorf("stats = %+v, want Total=2 WithCVE=1 WithCVSS=2", stats)
	}
	if stats.ByLevel[SeverityHigh] != 1 || stats.ByLevel[SeverityLow] != 1 {
		t.Errorf("ByLevel = %v, want HIGH=1 LOW=1", stats.ByLevel)
	}

	first := got[0]
	if first.ID != "BDU:2024-00001" {
		t.Errorf("ID = %q", first.ID)
	}
	// Дубликат CVE (разный регистр) должен схлопнуться в один.
	if !reflect.DeepEqual(first.CVEs, []string{"CVE-2022-27488"}) {
		t.Errorf("CVEs = %v, want [CVE-2022-27488]", first.CVEs)
	}
	if first.CVSS2Score != 9.7 || first.CVSS2Vector != "AV:N/AC:L/Au:N/C:C/I:P/A:C" {
		t.Errorf("CVSS = %v / %q", first.CVSS2Score, first.CVSS2Vector)
	}
	if first.SeverityLevel != SeverityHigh {
		t.Errorf("SeverityLevel = %q, want HIGH", first.SeverityLevel)
	}
	if first.IdentifyDate != "2023-12-12" || first.PublishDate != "2024-01-02" {
		t.Errorf("dates = %q / %q", first.IdentifyDate, first.PublishDate)
	}
	if len(first.Software) != 2 || first.Software[0].Vendor != "Fortinet Inc." {
		t.Errorf("Software = %+v", first.Software)
	}
	if !reflect.DeepEqual(first.Sources, []string{
		"https://nvd.nist.gov/vuln/detail/CVE-2022-27488",
		"https://fortiguard.com/psirt/FG-IR-22-038",
	}) {
		t.Errorf("Sources = %v", first.Sources)
	}

	if len(got[1].CVEs) != 0 {
		t.Errorf("вторая запись не должна иметь CVE: %v", got[1].CVEs)
	}
}

func TestNormalizeDate(t *testing.T) {
	cases := map[string]string{
		"12.12.2023": "2023-12-12",
		"07.07.2016": "2016-07-07",
		"":           "",
		"мусор":      "",
		"2023-01-01": "", // неверный формат ФСТЭК
	}
	for in, want := range cases {
		if got := normalizeDate(in); got != want {
			t.Errorf("normalizeDate(%q) = %q, want %q", in, got, want)
		}
	}
}
