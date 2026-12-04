package main

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"regexp"
	"strings"

	"github.com/hanlinai/trajrl-cli/internal/attest"
	"github.com/hanlinai/trajrl-cli/internal/cli/clierr"
	"github.com/hanlinai/trajrl-cli/internal/cli/keycmd"
	"github.com/hanlinai/trajrl-cli/internal/proto"
	"github.com/hanlinai/trajrl-cli/internal/tui"
)

// offer is one entry of the entry point's "offers --json" (ID), or of
// its "sizes --json" (Name).
type offer struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Machine    string   `json:"machine"`
	Region     string   `json:"region"`
	CPUModel   string   `json:"cpu_model"`
	VCPUs      int      `json:"vcpus"`
	MemoryGiB  int      `json:"memory_gib"`
	GPUs       int      `json:"gpus"`
	GPUModel   string   `json:"gpu_model"`
	Free       *int     `json:"free"`
	PerHour    *float64 `json:"per_hour"`
	Currency   string   `json:"currency"`
	DiskGiB    int      `json:"disk_gib"`
	MaxDiskGiB int      `json:"max_disk_gib"`
}

func (s offer) disk() string {
	switch {
	case s.DiskGiB == 0:
		return ""
	case s.MaxDiskGiB > s.DiskGiB:
		return fmt.Sprintf("%d-%d GiB", s.DiskGiB, s.MaxDiskGiB)
	}
	return fmt.Sprintf("%d GiB", s.DiskGiB)
}

func (s offer) label() string {
	if s.ID != "" {
		return s.ID
	}
	return s.Name
}

func (s offer) size() string {
	return s.label()[strings.LastIndex(s.label(), ":")+1:]
}

func (s offer) list() string {
	if s.ID != "" {
		return "offers"
	}
	return "sizes"
}

func (s offer) free() bool { return s.Free == nil || *s.Free > 0 }

// vramGB is the memory of one GPU of each model, in GB.
var vramGB = map[string]int{"h100": 80, "h800": 80, "h200": 141, "h20": 96, "b200": 180, "b300": 288}

func (s offer) title() string {
	m := strings.ToUpper(s.GPUModel)
	if _, ok := vramGB[s.GPUModel]; ok {
		m = "NVIDIA " + m
	}
	return fmt.Sprintf("%d × %s", s.GPUs, m)
}

func (s offer) vram() string {
	if gb, ok := vramGB[s.GPUModel]; ok {
		return fmt.Sprintf("%s GB VRAM", thousands(gb*s.GPUs))
	}
	return ""
}

func thousands(n int) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func money(currency string, v float64) string {
	sign := ""
	if v < 0 {
		sign, v = "-", -v
	}
	n := fmt.Sprintf("%.2f", v)
	if v != 0 && v < 0.01 {
		n = strings.TrimRight(fmt.Sprintf("%.6f", v), "0")
	}
	if currency == "" || currency == "USD" {
		return sign + "$" + n
	}
	return sign + n + " " + currency
}

// gpuSizes is the entry point's sizes; it stops trajrl when they cannot be read.
func gpuSizes(c *config) []offer {
	out, err := entryOutput(c, "sizes", "--json")
	var all []offer
	if err == nil {
		err = json.Unmarshal(out, &all)
	}
	if err != nil {
		os.Exit(failNext(clierr.Failed, prog+" sizes", "the sizes on offer could not be read (%v), so whether a GPU machine is free, its price and whether your balance pays an hour of it are not known: nothing was rented; try again. next: %s sizes", err, prog))
	}
	return all
}

type priceList struct {
	Currency       string             `json:"currency"`
	SizePerHour    map[string]float64 `json:"size_per_hour"`
	StoppedPerHour map[string]float64 `json:"stopped_per_hour"`
	DiskGiBPerHour float64            `json:"disk_gib_per_hour"`
	err            error
}

var pricesSeen *priceList

func billingPrices(c *config) *priceList {
	if pricesSeen == nil {
		pricesSeen = &priceList{}
		out, err := entryOutput(c, "billing", "prices", "--json")
		if err == nil {
			err = json.Unmarshal(out, pricesSeen)
		}
		pricesSeen.err = err
	}
	return pricesSeen
}

const noOffers = `unknown command "offers"`

func offersOn(c *config) ([]offer, bool) {
	out, err := entryOutput(c, "offers", "--json")
	if err != nil && strings.Contains(err.Error(), noOffers) {
		return nil, false
	}
	var all []offer
	if err == nil {
		err = json.Unmarshal(out, &all)
	}
	if err != nil {
		os.Exit(failNext(clierr.Failed, prog+" offers", "the machines on offer could not be read (%v), so which are free, their prices and whether your balance pays an hour of one are not known: nothing was created; try again. next: %s offers", err, prog))
	}
	return all, true
}

// pickOffer asks for one of the machines on offer, in a terminal (gpuOnly:
// of the GPU machines); it stops trajrl when there is none to pick, or
// when the pick is cancelled.
func pickOffer(c *config, gpuOnly bool) *offer {
	all, listed := offersOn(c)
	if !listed {
		if !gpuOnly {
			return nil
		}
		all = gpuSizes(c)
		for i := range all {
			all[i].Currency = billingPrices(c).Currency
		}
	}
	var rows []offer
	free := false
	for _, s := range all {
		if s.GPUs > 0 || !gpuOnly {
			rows = append(rows, s)
			free = free || s.free()
		}
	}
	what, title, list := "machine", "Select a machine", "offers"
	if gpuOnly {
		what, title = "GPU machine", "Select a dedicated GPU machine"
	}
	if !listed {
		list = "sizes"
	}
	switch {
	case len(rows) == 0:
		os.Exit(failNext(clierr.Failed, prog+" "+list, "no %s is offered here now. next: %s %s", what, prog, list))
	case !free && gpuOnly:
		os.Exit(failNext(clierr.Failed, prog+" "+list, "no GPU machine is free now: each is rented whole, to one sandbox; try later. next: %s %s", prog, list))
	case !free:
		os.Exit(failNext(clierr.Failed, prog+" "+list, "no machine is free now; try later. next: %s %s", prog, list))
	}
	i, err := tui.Pick(title, offerHeader, offerRows(rows))
	if err != nil {
		os.Exit(fail(1, "%v", err))
	}
	if i < 0 {
		fmt.Fprintln(os.Stderr, "Cancelled; nothing was created.")
		os.Exit(130)
	}
	return &rows[i]
}

var offerHeader = []string{"MACHINE", "vCPU", "MEMORY", "DISK", "GPU", "PER HOUR", "FREE", "REGION", "CPU"}

var cpuMarks = strings.NewReplacer("(R)", "", "(r)", "", "(TM)", "", "(tm)", "")

func offerRows(offers []offer) []tui.Choice {
	or := func(s string) string {
		if s == "" {
			return "-"
		}
		return s
	}
	rows := make([]tui.Choice, len(offers))
	for i, s := range offers {
		machine, gpu, price, free := s.Machine, "-", "-", "yes"
		if machine == "" {
			machine = s.label()
		}
		picked := fmt.Sprintf("%s · %d vCPU · %d GiB", machine, s.VCPUs, s.MemoryGiB)
		if s.GPUs > 0 {
			gpu = s.title()
			picked = machine + " · " + gpu
		}
		if d := s.disk(); d != "" {
			picked += " · " + d + " disk"
		}
		if s.PerHour != nil {
			price = money(s.Currency, *s.PerHour)
			picked += " · " + price + " / hour"
		}
		switch {
		case !s.free():
			free = "none"
		case s.Free != nil:
			free = fmt.Sprint(*s.Free)
		}
		rows[i] = tui.Choice{Free: s.free(), Picked: picked, Cells: []string{machine, fmt.Sprint(s.VCPUs), fmt.Sprintf("%d GiB", s.MemoryGiB), or(s.disk()), gpu, price, free,
			or(s.Region), or(strings.Join(strings.Fields(cpuMarks.Replace(s.CPUModel)), " "))}}
	}
	return rows
}

func offerByID(c *config, id string) (offer, bool) {
	all, _ := offersOn(c)
	for _, s := range all {
		if s.ID == id {
			return s, true
		}
	}
	size := id[strings.LastIndex(id, ":")+1:]
	return offer{ID: id, GPUs: proto.SizeGPUs(size), GPUModel: proto.SizeModel(size)}, false
}

// gpuOffer is size's entry among the platform's GPU sizes, and whether it
// is listed there; a size not listed is known by its name alone.
func gpuOffer(c *config, size string) (offer, bool) {
	for _, s := range gpuSizes(c) {
		if s.Name == size && s.GPUs > 0 {
			return s, true
		}
	}
	return offer{Name: size, GPUs: proto.SizeGPUs(size), GPUModel: proto.SizeModel(size)}, false
}

func afford(balance, perHour, burn float64) (int, bool) {
	if balance < perHour+burn {
		return 0, false
	}
	return int(math.Floor(balance / (perHour + burn))), true
}

func aboutHours(n int) string {
	if n == 1 {
		return "about 1 hour"
	}
	return fmt.Sprintf("about %d hours", n)
}

var safeWord = regexp.MustCompile(`^[A-Za-z0-9@%+=:,./_-]+$`)

func shellJoin(args []string) string {
	q := make([]string, len(args))
	for i, a := range args {
		if safeWord.MatchString(a) {
			q[i] = a
		} else {
			q[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
	}
	return strings.Join(q, " ")
}

func pageLine(k, v string) { fmt.Fprintf(os.Stderr, "  %-10s %s\n", k, v) }

func dataNote(args []string) string {
	name, _ := keycmd.NameOfNew(args)
	return fmt.Sprintf("on that machine only; a copy elsewhere exists only if you make one: %s backup new %s", prog, name)
}

func hourCovered(c *config, what string, perHour float64, cur string, yes bool) (string, string) {
	var bill struct {
		Currency    string  `json:"currency"`
		Balance     float64 `json:"balance"`
		BurnPerHour float64 `json:"burn_per_hour"`
	}
	out, err := entryOutput(c, "billing", "--json")
	if err == nil {
		err = json.Unmarshal(out, &bill)
	}
	// Only a platform without billing (the entry point's "billing is
	// not in use here") rents without a balance; any other failure to
	// see the balance rents nothing.
	if err != nil && !strings.Contains(err.Error(), billingNotInUse) {
		os.Exit(failNext(clierr.Failed, prog+" billing", "your balance could not be read (%v), so it is not known to pay an hour of %s (%s): nothing was rented; try again. next: %s billing", err, what, money(cur, perHour), prog))
	}
	if err != nil {
		return "", cur
	}
	if cur == "" {
		cur = bill.Currency
	}
	hours, ok := afford(bill.Balance, perHour, bill.BurnPerHour)
	if !ok {
		with := ""
		if bill.BurnPerHour > 0 {
			with = fmt.Sprintf(" with what runs now (%s / hour)", money(cur, bill.BurnPerHour))
		}
		os.Exit(failNext(clierr.Failed, prog+" billing", "your balance, %s, is less than one hour of %s (%s)%s: add credit first (%s billing topup AMOUNT). next: %s billing", money(cur, bill.Balance), what, money(cur, perHour), with, prog, prog))
	}
	if yes {
		return fmt.Sprintf("balance %s, %s", money(cur, bill.Balance), aboutHours(hours)), cur
	}
	balance := fmt.Sprintf("%s prepaid · %s at this rate", money(cur, bill.Balance), aboutHours(hours))
	if bill.BurnPerHour > 0 {
		balance += fmt.Sprintf(" with what runs now (%s / hour)", money(cur, bill.BurnPerHour))
	}
	return balance, cur
}

func diskNote(args []string, s offer) string {
	asked := newLine(args).EntryValue("disk")
	switch {
	case s.DiskGiB > 0 && s.MaxDiskGiB <= s.DiskGiB:
		return fmt.Sprintf("%d GiB, this machine's own: it is not chosen and does not grow", s.DiskGiB)
	case asked != "":
		return asked + " GiB"
	case s.DiskGiB > 0:
		return fmt.Sprintf("%d GiB (--disk GIB: up to %d)", s.DiskGiB, s.MaxDiskGiB)
	}
	return "the platform's default"
}

func showOffer(c *config, args []string, s offer) {
	head := fmt.Sprintf("%s · %d vCPU · %d GiB", s.Machine, s.VCPUs, s.MemoryGiB)
	for _, x := range []string{strings.Join(strings.Fields(cpuMarks.Replace(s.CPUModel)), " "), s.Region} {
		if x != "" {
			head += " · " + x
		}
	}
	cur, balance := s.Currency, ""
	if s.PerHour != nil && *s.PerHour > 0 {
		balance, cur = hourCovered(c, s.label(), *s.PerHour, cur, false)
	}
	fmt.Fprintf(os.Stderr, "\n%s\n", head)
	if s.PerHour != nil {
		pageLine("Price", money(cur, *s.PerHour)+" / hour while it runs, billed by the second")
	}
	if d := s.disk(); d != "" {
		pageLine("Disk", diskNote(args, s))
	}
	if balance != "" {
		pageLine("Balance", balance)
	}
	pageLine("Data", dataNote(args))
	fmt.Fprintln(os.Stderr)
}

// confirmGPU sees that a GPU machine is rented only on purpose: a launch
// policy for it is accepted, a machine is free and the balance pays an
// hour of it, and the owner has seen its price and said yes (on a terminal
// always at its question, -y or not; without one, -y). given is the owner's command line, for the one to run again.
func confirmGPU(c *config, args, given []string, s offer, listed, yes bool) []string {
	gpuPolicy(args, s)
	if listed && !s.free() {
		os.Exit(failNext(clierr.Failed, prog+" "+s.list(), "no %s machine is free now: each is rented whole, to one sandbox; try later. next: %s %s", s.label(), prog, s.list()))
	}
	asJSON := clierr.WantsJSON(args[1:])
	if interactive() && !asJSON {
		yes = false
	} else if !yes {
		again := prog + " " + shellJoin(given) + " -y"
		os.Exit(failNext(clierr.NeedsOwner, again, "%s is a whole GPU machine, rented by the hour: without a terminal to confirm on, it is rented only with -y: %s (%s %s shows its price)", s.label(), again, prog, s.list()))
	}

	var prices priceList
	perHour, priced := 0.0, false
	if listed {
		prices = *billingPrices(c)
		perHour, priced = prices.SizePerHour[s.Name]
		if s.PerHour != nil && (!priced || s.ID != "") {
			perHour, priced = *s.PerHour, s.ID == "" || *s.PerHour > 0
		}
	}
	cur := prices.Currency
	if s.Currency != "" {
		cur = s.Currency
	}
	balance := ""
	if priced && perHour > 0 {
		balance, cur = hourCovered(c, s.label(), perHour, cur, yes)
	}

	if yes {
		if !asJSON {
			sum := fmt.Sprintf("Renting %s (%s)", s.label(), s.title())
			switch {
			case !listed:
				sum += " · price not known: it is not among " + prog + " " + s.list()
			case priced:
				sum += " · " + money(cur, perHour) + " / hour"
			default:
				sum += " · price not known"
			}
			if balance != "" {
				sum += " · " + balance
			}
			fmt.Fprintln(os.Stderr, sum)
			fmt.Fprintln(os.Stderr, "Its data is "+dataNote(args))
		}
		return append(args, "--gpu-confirmed")
	}

	res := fmt.Sprintf("%d GPUs", s.GPUs)
	if v := s.vram(); v != "" {
		res += " (" + v + ")"
	}
	if s.VCPUs > 0 {
		res += fmt.Sprintf(" · %d vCPU · %d GiB", s.VCPUs, s.MemoryGiB)
	}
	res += " · disk: " + diskNote(args, s)
	line := pageLine
	fmt.Fprintf(os.Stderr, "\n%s · dedicated machine (%s)\n", s.title(), s.label())
	line("Resources", res)
	perr := prices.err
	switch {
	case !listed:
		line("Price", "not known: "+s.label()+" is not among "+prog+" "+s.list()+"; whether a machine is free is not known either")
		line("Stopped", "the machine stays yours")
	case priced:
		line("Price", money(cur, perHour)+" / hour while it runs, billed by the second")
		stopped := "the machine stays yours"
		if perr == nil {
			stopped += "; disk " + money(cur, prices.DiskGiBPerHour*730) + " per GiB-month"
			if p, ok := prices.StoppedPerHour[s.size()]; ok {
				stopped += ", plus " + money(cur, p) + " / hour"
			}
		}
		line("Stopped", stopped)
	case perr != nil && strings.Contains(perr.Error(), "billing is off"):
		line("Price", "no price applies here (billing is off)")
		line("Stopped", "the machine stays yours")
	default:
		line("Price", "not known: "+errText(perr))
		line("Stopped", "the machine stays yours")
	}
	line("Delete", "frees the machine; its disk is removed")
	line("Data", dataNote(args))
	if balance != "" {
		line("Balance", balance)
	}
	if !noYes("Rent this machine?") {
		fmt.Fprintln(os.Stderr, "Not rented; nothing was created.")
		os.Exit(1)
	}
	return append(args, "--gpu-confirmed")
}

func errText(err error) string {
	if err == nil {
		return "no price for this size"
	}
	return err.Error()
}

// gpuPolicy stops trajrl when no launch policy it would verify with is for
// s's GPUs: the machine would be rented, and its unlock refused.
func gpuPolicy(args []string, s offer) {
	files := newLine(args).Own("policy")
	if len(files) == 0 {
		files, _ = policies()
	}
	for _, f := range files {
		if p, err := attest.LoadPolicy(f); err == nil && p.GPUs == s.GPUs && strings.EqualFold(p.GPUModel, s.GPUModel) {
			return
		}
	}
	os.Exit(failNext(clierr.Failed, prog+" policy add FILE", "no launch policy you accept is for %s (%d × %s GPUs): its unlock would be refused, so nothing was rented. Add the policy for it with %s policy add FILE, or give -policy FILE", s.label(), s.GPUs, s.GPUModel, prog))
}

// newLine is args read as trajrl and the entry point read them
// (newFirst refused them before if they cannot be).
func newLine(args []string) *keycmd.NewArgs {
	n, err := keycmd.ParseNew(args)
	if err != nil {
		os.Exit(failNext(clierr.Usage, "", "new's flags cannot be read as the platform would read them: %v", err))
	}
	return n
}

// noYes asks a question whose default is no.
func noYes(q string) bool {
	for {
		switch strings.ToLower(askLine(q + " [y/N]: ")) {
		case "y", "yes":
			return true
		case "", "n", "no":
			return false
		}
	}
}

// billingNotInUse is what the entry point's billing says where there is no
// billing (internal/control/billing.go, Service.Bill).
const billingNotInUse = "billing is not in use here"
