//go:build images

package images_test

import (
	"fmt"
	"maps"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const nobody = "65532"

// What the kernel says of a component's process, rather than what the engine
// was asked for: who it runs as, what it may do, where it can write and which
// ports it holds open.
type posture struct {
	status    map[string]string
	writable  []string
	listening []string
}

var kernelFilesystems = []string{"proc", "sysfs", "devpts", "mqueue", "cgroup2", "tmpfs"}

func postureOf(pid int) (posture, error) {
	found := posture{status: map[string]string{}}
	at := fmt.Sprintf("/proc/%d/", pid)
	status, err := os.ReadFile(at + "status")
	if err != nil {
		return found, err
	}
	for _, line := range strings.Split(string(status), "\n") {
		name, value, _ := strings.Cut(line, ":")
		found.status[name] = strings.Join(strings.Fields(value), " ")
	}
	mounts, err := os.ReadFile(at + "mountinfo")
	if err != nil {
		return found, err
	}
	for _, line := range strings.Split(strings.TrimSpace(string(mounts)), "\n") {
		mounted, device, _ := strings.Cut(line, " - ")
		fields := strings.Fields(mounted)
		filesystem, _, _ := strings.Cut(device, " ")
		if slices.Contains(strings.Split(fields[5], ","), "rw") && !slices.Contains(kernelFilesystems, filesystem) {
			found.writable = append(found.writable, fields[4])
		}
	}
	for _, table := range []string{"net/tcp", "net/tcp6", "net/udp", "net/udp6"} {
		open, err := os.ReadFile(at + table)
		if err != nil {
			return found, err
		}
		found.listening = append(found.listening, listeners(string(open), strings.HasPrefix(table, "net/udp"))...)
	}
	slices.Sort(found.listening)
	return found, nil
}

// The engine answers a container's names from an address of the container's own
// loopback, which is the one listener here no component opened.
func listeners(table string, datagrams bool) []string {
	const listening, engine = "0A", "0B00007F"
	var open []string
	for _, line := range strings.Split(strings.TrimSpace(table), "\n")[1:] {
		fields := strings.Fields(line)
		address, port, _ := strings.Cut(fields[1], ":")
		if address == engine || (!datagrams && fields[3] != listening) {
			continue
		}
		number, _ := strconv.ParseUint(port, 16, 16)
		open = append(open, strconv.FormatUint(number, 10))
	}
	return open
}

func (p posture) check(t *testing.T, ports []string) {
	t.Helper()
	four := strings.Join([]string{nobody, nobody, nobody, nobody}, " ")
	for _, held := range []struct{ line, want string }{
		{"Uid", four}, {"Gid", four},
		{"CapInh", "0000000000000000"}, {"CapPrm", "0000000000000000"}, {"CapEff", "0000000000000000"},
		{"CapBnd", "0000000000000000"}, {"CapAmb", "0000000000000000"},
		{"NoNewPrivs", "1"}, {"Seccomp", "2"},
	} {
		if p.status[held.line] != held.want {
			t.Errorf("the process runs with %s %q, want %q", held.line, p.status[held.line], held.want)
		}
	}
	for _, group := range strings.Fields(p.status["Groups"]) {
		if group != nobody {
			t.Errorf("the process belongs to the group %s, want none but %s", group, nobody)
		}
	}
	if len(p.writable) > 0 {
		t.Errorf("the process can write to %v, want a read-only filesystem", p.writable)
	}
	if !slices.Equal(p.listening, ports) {
		t.Errorf("the process holds the ports %v open, and is configured to listen on %v", p.listening, ports)
	}
}

func configuredPorts(settings []string) []string {
	var ports []string
	for _, setting := range settings {
		name, value, _ := strings.Cut(setting, "=")
		host, port, err := net.SplitHostPort(value)
		if strings.HasPrefix(name, "SEAGULL_") && strings.HasSuffix(name, "_ADDRESS") && err == nil && host == "0.0.0.0" {
			ports = append(ports, port)
		}
	}
	slices.Sort(ports)
	return ports
}

func TestEveryImageRunsConfinedAsItIsListed(t *testing.T) {
	services := release.served(t)
	jobs := release.migrated(t)
	running, err := release.inspect(append(slices.Clone(services), slices.Collect(maps.Keys(jobs))...)...)
	if err != nil {
		t.Fatal(err)
	}
	if len(release.images.images) != len(running) {
		t.Errorf("images.json lists %d images, and %d components run", len(release.images.images), len(running))
	}
	for _, listed := range release.images.images {
		t.Run(listed.Component, func(t *testing.T) {
			ran, known := running[listed.Component]
			if !known {
				t.Fatal("no service of the platform runs this image")
			}
			if ran.Config.Image != listed.reference {
				t.Errorf("it runs %s, want %s", ran.Config.Image, listed.reference)
			}
			if listed.declares.User != nobody+":"+nobody {
				t.Errorf("the image names the user %q, want %s:%s whoever runs it", listed.declares.User, nobody, nobody)
			}
			if title := listed.declares.Labels["org.opencontainers.image.title"]; title != listed.Component {
				t.Errorf("the image says it is %q", title)
			}
			if job, isJob := jobs[listed.Component]; isJob {
				job.interrupted.seen.check(t, nil)
				return
			}
			seen, err := postureOf(ran.State.Pid)
			if err != nil {
				t.Fatal(err)
			}
			seen.check(t, configuredPorts(ran.Config.Env))
		})
	}
}
