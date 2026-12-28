package decode

import (
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "réécrire les fichiers frames.txt de testdata")

func from(source string, frame []byte) []byte { copy(frame[6:12], mac(source)); return frame }

// framesFile returns the functions that describe a frame of a reference site
// and that compare the whole with testdata.
func framesFile(t *testing.T, site string) (add func(minute int, comment string, frame []byte), finish func()) {
	var out strings.Builder
	fmt.Fprintf(&out, "# Trames synthétiques « %s » : date UTC, puis trame Ethernet en hexadécimal.\n"+
		"# Généré par : go test ./internal/decode -run %s -update\n", strings.ReplaceAll(site, "-", " "), t.Name())
	start := time.Date(2026, 1, 2, 8, 0, 0, 0, time.UTC)
	add = func(minute int, comment string, frame []byte) {
		fmt.Fprintf(&out, "\n# %s\n%s %s\n", comment, start.Add(time.Duration(minute)*time.Minute).Format(time.RFC3339), hex.EncodeToString(frame))
	}
	return add, func() {
		t.Helper()
		path := "../../testdata/" + site + "/frames.txt"
		if *update {
			if err := os.MkdirAll("../../testdata/"+site, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(out.String()), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		file, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(file) != out.String() {
			t.Errorf("%s ne correspond plus à ce test ; relancer avec -update", path)
		}
	}
}

// TestBoxFrames keeps the replayed frames in step with their readable
// description below. cmd/probe replays the file.
func TestBoxFrames(t *testing.T) {
	const (
		box, boxLocal    = serverMAC, "fe80::1"
		pc, pcIP         = clientMAC, clientIP
		printer          = "00:11:22:00:00:0b"
		printerIP        = "192.168.1.20" // static
		phone, phoneIP4  = "00:11:22:00:00:0c", "192.168.1.51"
		mobileIP         = "192.168.1.52"
		mac1, macIP      = "00:11:22:00:00:0d", "192.168.1.53"
		server, serverIP = "00:11:22:00:00:0e", "192.168.1.10"
		mystery          = "00:11:22:00:00:0f"
		silent           = "00:11:22:00:00:10"
	)
	speaks := func(mac, ip, target string) []byte { return arp(1, mac, mac, ip, target) }
	request := func(client string, options ...option) []byte {
		d := fromClient(3, options...)
		d.etherSrc, d.chaddr = client, client
		return d.frame()
	}
	ack := func(client, ip string) []byte {
		d := fromServer(5, ip)
		d.chaddr = client
		return d.frame()
	}

	add, finish := framesFile(t, "box-seule")
	defer finish()
	add(0, "Box : ARP", speaks(box, "192.168.1.1", pcIP))
	add(1, "Box : annonce de routeur IPv6", from(box, ndp{134, 0, 255, boxLocal, "", 1, box}.frame()))
	add(2, "PC Windows : demande DHCP", request(pc, text(12, "PC-COMPTA"), text(60, "MSFT 5.0"), option{55, []byte{1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252}}))
	add(2, "PC Windows : attribution par la box", ack(pc, pcIP))
	add(3, "Équipement inconnu : ARP seul, jamais revu", speaks(mystery, "192.168.1.60", "192.168.1.1"))
	add(4, "Appareil silencieux : seule l'attribution est visible", ack(silent, "192.168.1.61"))
	add(5, "Box : cherche une adresse sans réponse, qui ne prouve aucun appareil", speaks(box, "192.168.1.1", "192.168.1.77"))
	add(50, "Imprimante à IP fixe : ARP", speaks(printer, printerIP, "192.168.1.1"))
	add(50, "Imprimante : mDNS", from(printer, mdnsFrame(printerIP, mdns4, response(
		srv("ACME Laser 4.1", "_ipp", "imp-accueil"),
		txt("ACME Laser 4.1", "_ipp", "txtvers=1", "ty=ACME Laser 4.1 Series", "rp=ipp/print", "usb_MFG=ACME", "usb_MDL=Laser 4.1", "adminurl=http://192.0.2.1/"),
		srv("ACME Laser 4.1", "_pdl-datastream", "imp-accueil"),
		address("imp-accueil", printerIP)))))
	add(51, "Téléphone IP : demande DHCP", request(phone, text(12, "SEP00112200000C"), text(60, "Cisco Systems, Inc. IP Phone CP-7965G")))
	add(51, "Téléphone IP : attribution", ack(phone, phoneIP4))
	add(52, "Téléphone IP : ARP", speaks(phone, phoneIP4, "192.168.1.1"))
	add(53, "Mobile à MAC privée : demande DHCP", request(phoneMAC, text(60, "android-dhcp-14")))
	add(53, "Mobile à MAC privée : ARP", speaks(phoneMAC, mobileIP, "192.168.1.1"))
	add(54, "Mobile à MAC privée : NDP", ndp{135, 0, 255, phoneIP, "2001:db8::1", 1, phoneMAC}.frame())
	add(55, "Mac : mDNS", from(mac1, mdnsFrame(macIP, mdns4, response(
		txt("Mac de test", "_device-info", "model=MacBookPro18,1"), address("mac-de-test", macIP)))))
	add(56, "Serveur partageant une imprimante : mDNS", from(server, mdnsFrame(serverIP, mdns4, response(
		srv("ACME Color @ srv", "_ipp", "srv"),
		txt("ACME Color @ srv", "_ipp", "ty=ACME Color", "rp=printers/color", "usb_MFG=ACME", "usb_MDL=Color"),
		address("srv", serverIP)))))
	add(58, "PC Windows : ARP", speaks(pc, pcIP, "192.168.1.1"))
	add(59, "Box : ARP", speaks(box, "192.168.1.1", pcIP))
}
