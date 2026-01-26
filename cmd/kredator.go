// cmd/kredator.go
//
// kredator DSCP tc agent (single Go file) WITHOUT libbpfgo.
// We only use:
//   - github.com/cilium/ebpf   (pure-Go ELF loader + map/program FDs + pin map)
//   - github.com/vishvananda/netlink (tc clsact + bpf filter attach)
//
// This avoids depending on the system libbpf version entirely.
//
// Defaults (no flags needed for these):
//   - BPF object:  ./kredator.bpf.o
//   - rules file:  ./nano_rules.json
//   - windowN:     100 (fixed; no -window flag)
//   - pinned map:  /sys/fs/bpf/cfg_map
//
// Typical usage:
//   sudo ./kredator -attach -iface eth0
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
)

////////////////////////////////////////////////////////////////////////////////
// Defaults
////////////////////////////////////////////////////////////////////////////////

const (
	defaultObjPath = "./kredator.bpf.o"
	defaultRules   = "./nano_rules.json"
	defaultCfgPin  = "/sys/fs/bpf/cfg_map"
	defaultWindowN = 100

	// These must match section names in kredator.bpf.o
	// If your BPF C uses SEC("tc/ingress") and SEC("tc/egress") then the function
	// names are typically the program names inside the ELF.
	progIngressName = "ipv4_dscp_ingress"
	progEgressName  = "ipv4_dscp_egress"

	// tc slot identity (idempotent replace)
	tcPrio   = 1
	tcHandle = 1

	// ETH_P_ALL = 0x0003
	ethPAll = 0x0003
)

////////////////////////////////////////////////////////////////////////////////
// JSON schema (nano_rules.json)
////////////////////////////////////////////////////////////////////////////////

type NanoRulesFile struct {
	NanoRules []Rule `json:"nano_rules"`
}

type Rule struct {
	RuleID      uint32     `json:"ruleID"`
	DSCPEnabled bool       `json:"dscp_enabled"`
	DSCP        []DSCPItem `json:"dscp"`
}

type DSCPItem struct {
	Name  string `json:"name"`
	DSCP  uint8  `json:"dscp"`  // 0..63
	Value uint8  `json:"value"` // percent; must sum to 100
}

////////////////////////////////////////////////////////////////////////////////
// cfg_map value layout (MUST match BPF struct exactly)
////////////////////////////////////////////////////////////////////////////////

type DSCPConfig struct {
	WindowN     uint32
	DSCPPremium uint8
	DSCPDefault uint8
	DSCPBest    uint8
	Pad0        uint8
	WPremium    uint8
	WDefault    uint8
	WBest       uint8
	Pad1        uint8
}

////////////////////////////////////////////////////////////////////////////////
// Helpers
////////////////////////////////////////////////////////////////////////////////

func normalizeName(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "_", "")
	s = strings.ReplaceAll(s, "-", "")
	return strings.ToLower(s)
}

func buildCfg(rule Rule) (DSCPConfig, error) {
	var cfg DSCPConfig
	cfg.WindowN = defaultWindowN

	var okP, okD, okB bool
	for _, it := range rule.DSCP {
		switch normalizeName(it.Name) {
		case "premium":
			cfg.DSCPPremium, cfg.WPremium = it.DSCP, it.Value
			okP = true
		case "default":
			cfg.DSCPDefault, cfg.WDefault = it.DSCP, it.Value
			okD = true
		case "besteffort":
			cfg.DSCPBest, cfg.WBest = it.DSCP, it.Value
			okB = true
		}
	}
	if !okP || !okD || !okB {
		return cfg, errors.New(`missing dscp entries: need "premium", "default", "bestEffort"`)
	}

	for name, v := range map[string]uint8{
		"premium": cfg.DSCPPremium,
		"default": cfg.DSCPDefault,
		"bestEffort": cfg.DSCPBest,
	} {
		if v > 63 {
			return cfg, fmt.Errorf("invalid DSCP for %s: %d (must be 0..63)", name, v)
		}
	}

	sum := int(cfg.WPremium) + int(cfg.WDefault) + int(cfg.WBest)
	if sum != 100 {
		return cfg, fmt.Errorf("weights must sum to 100, got %d", sum)
	}

	return cfg, nil
}

func ensureBPFFS() error {
	if _, err := os.Stat("/sys/fs/bpf"); err != nil {
		return err
	}
	return nil
}

////////////////////////////////////////////////////////////////////////////////
// Load BPF collection + pin cfg_map (no libbpfgo)
////////////////////////////////////////////////////////////////////////////////

// bpfObjects holds the specific map/progs we care about.
// Names must match the ELF object.
type bpfObjects struct {
	CfgMap *ebpf.Map `ebpf:"cfg_map"`

	Ingress *ebpf.Program `ebpf:"ipv4_dscp_ingress"`
	Egress  *ebpf.Program `ebpf:"ipv4_dscp_egress"`
}

// ensurePinnedCfgMapNoLibbpf:
//
// If /sys/fs/bpf/cfg_map exists:
//   - Open the pinned map and return it.
//
// If it does not exist:
//   - Load kredator.bpf.o using cilium/ebpf
//   - Extract cfg_map
//   - Pin cfg_map to /sys/fs/bpf/cfg_map
//   - Return the pinned map
//
// Note: We optionally keep program FDs too if attach=true.
//       cilium/ebpf can load both maps and programs from the ELF.
func ensurePinnedCfgMapNoLibbpf(objPath, cfgPinPath string, needPrograms bool) (*ebpf.Map, *ebpf.Program, *ebpf.Program, func(), error) {
	// Cleanup function for loaded objects (only used if we load the ELF).
	cleanup := func() {}

	// If pinned map exists, open it and return.
	if _, err := os.Stat(cfgPinPath); err == nil {
		m, err := ebpf.LoadPinnedMap(cfgPinPath, nil)
		if err != nil {
			return nil, nil, nil, cleanup, fmt.Errorf("LoadPinnedMap(%s): %w", cfgPinPath, err)
		}
		return m, nil, nil, func() { m.Close() }, nil
	}

	spec, err := ebpf.LoadCollectionSpec(objPath)
	if err != nil {
		return nil, nil, nil, cleanup, fmt.Errorf("LoadCollectionSpec(%s): %w", objPath, err)
	}

	var objs bpfObjects
	opts := &ebpf.CollectionOptions{}
	if err := spec.LoadAndAssign(&objs, opts); err != nil {
		return nil, nil, nil, cleanup, fmt.Errorf("LoadAndAssign: %w", err)
	}

	// If we loaded the ELF, we must close objects later.
	cleanup = func() {
		if objs.Ingress != nil {
			objs.Ingress.Close()
		}
		if objs.Egress != nil {
			objs.Egress.Close()
		}
		if objs.CfgMap != nil {
			objs.CfgMap.Close()
		}
	}

	if objs.CfgMap == nil {
		cleanup()
		return nil, nil, nil, func() {}, errors.New(`map "cfg_map" not found in ELF`)
	}

	if err := os.MkdirAll(filepath.Dir(cfgPinPath), 0755); err != nil {
		cleanup()
		return nil, nil, nil, func() {}, err
	}

	if err := objs.CfgMap.Pin(cfgPinPath); err != nil {
		cleanup()
		return nil, nil, nil, func() {}, fmt.Errorf("Pin(%s): %w", cfgPinPath, err)
	}

	fmt.Printf("pinned cfg_map at %s (created from %s)\n", cfgPinPath, objPath)

	if !needPrograms {
		// Caller only needs the map. Return map; close programs now.
		if objs.Ingress != nil {
			objs.Ingress.Close()
			objs.Ingress = nil
		}
		if objs.Egress != nil {
			objs.Egress.Close()
			objs.Egress = nil
		}
		return objs.CfgMap, nil, nil, cleanup, nil
	}

	// Attach requested: keep programs open and return them.
	if objs.Ingress == nil || objs.Egress == nil {
		cleanup()
		return nil, nil, nil, func() {}, errors.New("ingress/egress program not found in ELF (check progIngressName/progEgressName)")
	}
	return objs.CfgMap, objs.Ingress, objs.Egress, cleanup, nil
}

////////////////////////////////////////////////////////////////////////////////
// Parse JSON and write cfg_map
////////////////////////////////////////////////////////////////////////////////

func pushConfigs(cfgMap *ebpf.Map, rulesPath string) error {
	raw, err := os.ReadFile(rulesPath)
	if err != nil {
		return err
	}

	var f NanoRulesFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return err
	}

	for _, r := range f.NanoRules {
		if !r.DSCPEnabled {
			continue
		}

		cfg, err := buildCfg(r)
		if err != nil {
			return fmt.Errorf("ruleID=%d: %w", r.RuleID, err)
		}

		key := r.RuleID

		// Core write: cfg_map[ruleID] = DSCPConfig{WindowN=100, DSCPs, weights}
		//
		// This is how userspace encodes:
		//   "every 100 packets -> 50/30/20 distribution"
		// into bytes visible to the kernel BPF program.
		if err := cfgMap.Update(&key, &cfg, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("cfg_map update ruleID=%d: %w", key, err)
		}

		fmt.Printf(
			"cfg_map updated: ruleID=%d window=%d DSCP(p/d/b)=%d/%d/%d weights=%d/%d/%d\n",
			key, cfg.WindowN,
			cfg.DSCPPremium, cfg.DSCPDefault, cfg.DSCPBest,
			cfg.WPremium, cfg.WDefault, cfg.WBest,
		)
	}
	return nil
}

////////////////////////////////////////////////////////////////////////////////
// tc attach
////////////////////////////////////////////////////////////////////////////////

func ensureClsact(link netlink.Link) error {
	q := &netlink.GenericQdisc{
		QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex: link.Attrs().Index,
			Handle:    netlink.MakeHandle(0xffff, 0),
			Parent:    netlink.HANDLE_CLSACT,
		},
		QdiscType: "clsact",
	}
	if err := netlink.QdiscAdd(q); err != nil {
		if strings.Contains(err.Error(), "file exists") {
			return nil
		}
		return err
	}
	return nil
}

func attachTC(linkObj netlink.Link, parent uint32, progFD int, prio uint16, handle uint32, name string) error {
	f := &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: linkObj.Attrs().Index,
			Parent:    parent,
			Priority:  prio,
			Handle:    handle,
			Protocol:  uint16(ethPAll), // ETH_P_ALL
		},
		Fd:           progFD,
		Name:         name,
		DirectAction: true,
	}
	if err := netlink.FilterReplace(f); err != nil {
		return fmt.Errorf("FilterReplace(%s): %w", name, err)
	}
	return nil
}

func attachPrograms(iface string, ingressProg, egressProg *ebpf.Program) error {
	if _, err := net.InterfaceByName(iface); err != nil {
		return err
	}
	linkObj, err := netlink.LinkByName(iface)
	if err != nil {
		return err
	}
	if err := ensureClsact(linkObj); err != nil {
		return err
	}

	ingFD := ingressProg.FD()
	egrFD := egressProg.FD()

	prio := uint16(tcPrio)
	handle := uint32(tcHandle)

	if err := attachTC(linkObj, netlink.HANDLE_MIN_INGRESS, ingFD, prio, handle, "dscp_ingress"); err != nil {
		return err
	}
	if err := attachTC(linkObj, netlink.HANDLE_MIN_EGRESS, egrFD, prio, handle, "dscp_egress"); err != nil {
		return err
	}

	fmt.Printf("tc attached on %s (ingress+egress)\n", iface)
	return nil
}

////////////////////////////////////////////////////////////////////////////////
// main
////////////////////////////////////////////////////////////////////////////////

func main() {
	attach := flag.Bool("attach", false, "Attach tc ingress+egress programs")
	iface := flag.String("iface", "", "Interface name (required if -attach)")
	flag.Parse()

	objPath := defaultObjPath
	rulesPath := defaultRules
	cfgPinPath := defaultCfgPin

	if err := ensureBPFFS(); err != nil {
		panic(err)
	}
	if _, err := os.Stat(rulesPath); err != nil {
		panic(fmt.Errorf("default rules file missing: %s (%w)", rulesPath, err))
	}

	// Ensure cfg_map is pinned; load ELF only if needed.
	// If -attach is requested and cfg_map wasn't pinned, we also keep program FDs.
	cfgMap, ingProg, egrProg, cleanup, err := ensurePinnedCfgMapNoLibbpf(objPath, cfgPinPath, *attach)
	if err != nil {
		panic(err)
	}
	defer cleanup()

	// Update cfg_map from JSON.
	if err := pushConfigs(cfgMap, rulesPath); err != nil {
		panic(err)
	}

	// Optional: attach tc programs.
	if *attach {
		if *iface == "" {
			panic("when -attach is set, -iface is required (e.g. -iface eth0)")
		}

		// If cfg_map was already pinned, ensurePinnedCfgMapNoLibbpf returned ingProg/egrProg nil.
		// In that case we must load the ELF once to get program FDs for attaching.
		if ingProg == nil || egrProg == nil {
			_, ing, egr, tmpCleanup, err := ensurePinnedCfgMapNoLibbpf(objPath, cfgPinPath, true)
			if err != nil {
				panic(err)
			}
			defer tmpCleanup()
			ingProg, egrProg = ing, egr
		}

		if err := attachPrograms(*iface, ingProg, egrProg); err != nil {
			panic(err)
		}
	}

	fmt.Println("done.")
}

