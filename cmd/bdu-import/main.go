// Command bdu-import разбирает официальную выгрузку БДУ ФСТЭК (vulxml.xml) и
// нормализует записи в JSON для сборки БД trivy-db.
//
// Реализация парсера появится на шаге A1 (см. ROADMAP.md).
package main

import (
	"fmt"
	"os"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "bdu-import:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fmt.Println("bdu-import: скаффолд готов, парсер будет добавлен на шаге A1")
	return nil
}
