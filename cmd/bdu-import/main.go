// Command bdu-import разбирает официальную выгрузку БДУ ФСТЭК (vulxml.xml или
// vulxml.zip) и пишет нормализованные записи в JSONL для сборки БД trivy-db.
//
//	bdu-import -in vulxml.zip -out out/bdu.jsonl
//
// Если -out не задан, записи пишутся в stdout. Статистика печатается в stderr.
package main

import (
	"archive/zip"
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/dato-dev/trivy-fork-bdu-fstek/pkg/bdu"
)

// version проставляется линковщиком при релизной сборке (goreleaser).
var version = "dev"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "bdu-import:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("bdu-import", flag.ContinueOnError)
	in := fs.String("in", "vulxml.zip", "путь к vulxml.zip или vulxml.xml")
	out := fs.String("out", "", "путь к выходному JSONL (по умолчанию stdout)")
	showVersion := fs.Bool("version", false, "показать версию и выйти")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *showVersion {
		fmt.Println("bdu-import", version)
		return nil
	}

	// Источник XML: .zip распаковываем на лету, иначе читаем файл как есть.
	rc, err := openInput(*in)
	if err != nil {
		return err
	}
	defer rc.Close()

	// Приёмник JSONL.
	var w io.Writer = os.Stdout
	if *out != "" {
		if dir := filepath.Dir(*out); dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return fmt.Errorf("создание каталога вывода: %w", err)
			}
		}
		f, err := os.Create(*out)
		if err != nil {
			return fmt.Errorf("создание файла вывода: %w", err)
		}
		defer f.Close()
		w = f
	}
	bw := bufio.NewWriterSize(w, 1<<20)
	defer bw.Flush()

	enc := json.NewEncoder(bw)
	stats, err := bdu.Parse(rc, func(e bdu.Entry) error {
		return enc.Encode(e) // Encode добавляет '\n' — получаем JSONL
	})
	if err != nil {
		return err
	}
	if err := bw.Flush(); err != nil {
		return err
	}

	printStats(stats)
	return nil
}

// input объединяет io.Reader с необходимыми Close (файл + возможный zip).
type input struct {
	io.Reader
	closers []io.Closer
}

func (i *input) Close() error {
	var err error
	for _, c := range i.closers {
		if cerr := c.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}
	return err
}

// openInput открывает vulxml из .zip (первый *.xml внутри) или напрямую из .xml.
func openInput(path string) (*input, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("открытие входного файла: %w", err)
	}

	if !strings.HasSuffix(strings.ToLower(path), ".zip") {
		return &input{Reader: f, closers: []io.Closer{f}}, nil
	}

	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	zr, err := zip.NewReader(f, fi.Size())
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("чтение zip: %w", err)
	}
	for _, zf := range zr.File {
		if !strings.HasSuffix(strings.ToLower(zf.Name), ".xml") {
			continue
		}
		xr, err := zf.Open()
		if err != nil {
			f.Close()
			return nil, fmt.Errorf("распаковка %s: %w", zf.Name, err)
		}
		return &input{Reader: xr, closers: []io.Closer{xr, f}}, nil
	}
	f.Close()
	return nil, fmt.Errorf("в архиве %s не найден *.xml", path)
}

func printStats(s bdu.Stats) {
	fmt.Fprintln(os.Stderr, "=== bdu-import: статистика ===")
	fmt.Fprintf(os.Stderr, "всего записей:       %d\n", s.Total)
	if s.Total > 0 {
		fmt.Fprintf(os.Stderr, "с CVE-ссылкой:       %d (%d%%)\n", s.WithCVE, s.WithCVE*100/s.Total)
	}
	fmt.Fprintf(os.Stderr, "с CVSS 2.0:          %d\n", s.WithCVSS)
	for _, lvl := range []string{bdu.SeverityCritical, bdu.SeverityHigh, bdu.SeverityMedium, bdu.SeverityLow, bdu.SeverityUnknown} {
		if n := s.ByLevel[lvl]; n > 0 {
			fmt.Fprintf(os.Stderr, "  %-9s %d\n", lvl+":", n)
		}
	}
}
