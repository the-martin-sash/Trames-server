// Клиент AmneziaWG для проверки: открывает страницу через туннель, не трогая сеть компьютера.
// awg_probe АДРЕС MTU СТРАНИЦА < настройки в виде ключ=значение
package main

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
)

func must[T any](value T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return value
}

func main() {
	settings := must(io.ReadAll(os.Stdin))
	mtu := must(strconv.Atoi(os.Args[2]))
	tun, net, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(os.Args[1])}, nil, mtu)
	if err != nil {
		log.Fatal(err)
	}
	dev := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelVerbose, ""))
	if err := dev.IpcSet(string(settings)); err != nil {
		log.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		log.Fatal(err)
	}
	client := http.Client{Timeout: 25 * time.Second, Transport: &http.Transport{DialContext: net.DialContext}}
	answer := must(client.Get(os.Args[3]))
	fmt.Print(string(must(io.ReadAll(answer.Body))))
}
