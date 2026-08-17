package main

import (
	"fmt"
	"net/http"
	"os/exec"
)

func main() {
	// Exercise static os/exec and net/http code paths without launching a
	// process or sending a network request. This is a benign visibility/FP case.
	command := exec.Command("cmd.exe", "/c", "echo", "go-control")
	request, err := http.NewRequest(http.MethodGet, "https://example.invalid/control", nil)
	if err != nil {
		panic(err)
	}
	fmt.Println(command.Args[0], request.Method)
}
