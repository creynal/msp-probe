// Command labtool sends and records Ethernet frames for the isolated lab.
// It is never delivered; see scripts/lab-p07.sh.
package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const usage = `Usage :
  labtool replay <interface> <frames.txt>   émettre les trames d'un fichier
  labtool arp <interface> <mac> <ip> [vlan] émettre une annonce ARP
  labtool sniff <interface>                 afficher la date et le contenu des trames reçues
  labtool respond <interface> <ip=mac>...   simuler des appareils qui répondent en ARP
  labtool dns <ip> <ip=nom>...              simuler un serveur DNS, direct et inverse
  labtool https <ip:port> <ip certifiée> <certificat.pem>
                                            simuler un site, certificat ajouté au fichier
  labtool tailnet <répertoire>             valider le transport privé, voir scripts/lab-p14.sh
  labtool audit <trames> <ip sonde> <segment> <exclusions> <ip dns> <max/s>
                                            vérifier tout ce que la sonde a émis
  labtool summary <inventaire.json> <voisins>   résumer sans nom ni adresse
  labtool compare <obtenu.json> <attendu.json>  comparer sans dates ni UUID
`

func main() {
	args := os.Args[1:]
	var err error
	switch {
	case len(args) == 3 && args[0] == "replay":
		err = replay(args[1], args[2])
	case (len(args) == 4 || len(args) == 5) && args[0] == "arp":
		err = announce(args[1], args[2], args[3], len(args) == 5)
	case len(args) == 2 && args[0] == "sniff":
		err = sniff(args[1])
	case len(args) == 3 && args[0] == "compare":
		err = compare(args[1], args[2])
	case len(args) > 2 && args[0] == "respond":
		err = respond(args[1], args[2:])
	case len(args) > 2 && args[0] == "dns":
		err = serveDNS(args[1], args[2:])
	case len(args) == 4 && args[0] == "https":
		err = serveHTTPS(args[1], args[2], args[3])
	case len(args) == 2 && args[0] == "tailnet":
		err = checkTailnet(args[1])
	case len(args) == 7 && args[0] == "audit":
		err = audit(args[1], args[2:])
	case len(args) == 3 && args[0] == "summary":
		err = summarize(args[1], args[2])
	default:
		err = errors.New(usage)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func open(name string) (int, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return 0, err
	}
	const all = unix.ETH_P_ALL<<8 | unix.ETH_P_ALL>>8 // network byte order
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	return fd, unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: all, Ifindex: iface.Index})
}

func replay(name, path string) error {
	fd, err := open(name)
	if err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sent := 0
	lines := bufio.NewScanner(f)
	for lines.Scan() {
		if line := lines.Text(); line != "" && line[0] != '#' {
			_, text, _ := strings.Cut(line, " ")
			frame, err := hex.DecodeString(text)
			if err != nil {
				return err
			}
			if _, err := unix.Write(fd, frame); err != nil {
				return err
			}
			sent++
			time.Sleep(20 * time.Millisecond) // distinct dates, stable order
		}
	}
	fmt.Println(sent, "trames émises")
	return lines.Err()
}

func announce(name, macText, ipText string, tagged bool) error {
	mac, err := net.ParseMAC(macText)
	if err != nil {
		return err
	}
	ip, err := netip.ParseAddr(ipText)
	if err != nil {
		return err
	}
	fd, err := open(name)
	if err != nil {
		return err
	}
	frame := append([]byte{255, 255, 255, 255, 255, 255}, mac...)
	if tagged {
		frame = append(frame, 0x81, 0, 0, 20) // VLAN 20
	}
	frame = append(frame, 8, 6, 0, 1, 8, 0, 6, 4, 0, 1)
	frame = append(append(frame, mac...), ip.AsSlice()...)
	frame = append(append(frame, 0, 0, 0, 0, 0, 0), ip.AsSlice()...)
	_, err = unix.Write(fd, append(frame, make([]byte, 64-len(frame))...))
	return err
}

func sniff(name string) error {
	fd, err := open(name)
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "prêt")
	buffer := make([]byte, 2048)
	for {
		n, from, err := unix.Recvfrom(fd, buffer, 0)
		if errors.Is(err, unix.ENETDOWN) || errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if link, ok := from.(*unix.SockaddrLinklayer); ok && link.Pkttype != unix.PACKET_OUTGOING {
			fmt.Println(time.Now().UTC().Format(time.RFC3339Nano), hex.EncodeToString(buffer[:n]))
		}
	}
}

func compare(gotPath, wantPath string) error {
	var devices [2]map[string]any
	for i, path := range []string{gotPath, wantPath} {
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var document struct{ Devices []any }
		if err := json.Unmarshal(data, &document); err != nil {
			return err
		}
		devices[i] = make(map[string]any)
		for _, d := range document.Devices {
			strip(d)
			key, _ := json.Marshal(d.(map[string]any)["interfaces"])
			devices[i][string(key)] = d
		}
		if len(devices[i]) == 0 || len(devices[i]) != len(document.Devices) {
			return fmt.Errorf("%s : %d appareils, %d distincts", path, len(document.Devices), len(devices[i]))
		}
	}
	var errs []error
	for key, want := range devices[1] {
		if got := devices[0][key]; !reflect.DeepEqual(got, want) {
			g, _ := json.Marshal(got)
			w, _ := json.Marshal(want)
			errs = append(errs, fmt.Errorf("obtenu  %s\nattendu %s", g, w))
		}
	}
	for key := range devices[0] {
		if devices[1][key] == nil {
			errs = append(errs, fmt.Errorf("appareil inattendu %s", key))
		}
	}
	if len(errs) == 0 {
		fmt.Println(len(devices[0]), "appareils conformes")
	}
	return errors.Join(errs...)
}

// strip removes what depends on the time of the run.
func strip(v any) {
	switch v := v.(type) {
	case map[string]any:
		for key, value := range v {
			if slices.Contains([]string{"uuid", "state", "first_seen", "last_seen", "documented_at", "observed_at"}, key) {
				delete(v, key)
				continue
			}
			strip(value)
		}
	case []any:
		for _, item := range v {
			strip(item)
		}
	}
}
