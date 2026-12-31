package main

import (
	"cmp"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/hanlinai/trajrl-cli/internal/cli/clierr"
	"github.com/hanlinai/trajrl-cli/internal/cli/keycmd"
	"github.com/hanlinai/trajrl-cli/internal/proto"
	"github.com/hanlinai/trajrl-cli/internal/tui"
)

// offer is one entry of the entry point's "offers --json" (ID), or of
// its "sizes --json" (Name).
type offer struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Machine      string   `json:"machine"`
	Region       string   `json:"region"`
	CPUModel     string   `json:"cpu_model"`
	VCPUs        int      `json:"vcpus"`
	MemoryGiB    int      `json:"memory_gib"`
	GPUs         int      `json:"gpus"`
	GPUModel     string   `json:"gpu_model"`
	GPUMemoryGB  int      `json:"gpu_memory_gb"`
	Free         *int     `json:"free"`
	PerHour      *float64 `json:"per_hour"`
	Currency     string   `json:"currency"`
	DiskGiB      int      `json:"disk_gib"`
	MaxDiskGiB   int      `json:"max_disk_gib"`
	Confidential *bool    `json:"confidential"`
	Fits         []string `json:"fits"`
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
var vramGB = map[string]int{"h100": 80, "h800": 80, "h200": 141, "h20": 96, "b200": 180, "b300": 288, "rtx5090": 32}

func (s offer) title() string {
	m := strings.ToUpper(s.GPUModel)
	if _, ok := vramGB[s.GPUModel]; ok {
		m = "NVIDIA " + m
	}
	if s.Confidential != nil && !*s.Confidential {
		return fmt.Sprintf("%d × %s, not confidential", s.GPUs, m)
	}
	return fmt.Sprintf("%d × %s", s.GPUs, m)
}

func (s offer) vram() string {
	if gb := cmp.Or(s.GPUMemoryGB, vramGB[s.GPUModel]); gb > 0 {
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

// hasDisk is whether the offer can be taken with a disk of gib; 0: none was asked for.
func (s offer) hasDisk(gib int) bool {
	if gib == 0 || s.DiskGiB == 0 {
		return true
	}
	return gib == s.DiskGiB || gib < s.MaxDiskGiB && s.MaxDiskGiB > s.DiskGiB || gib == s.MaxDiskGiB
}

func sizesToPick(sizes, offers []offer, disk int) (cpu []offer, gpu, gpuFree bool) {
	for _, o := range offers {
		gpu, gpuFree = gpu || o.GPUs > 0, gpuFree || o.GPUs > 0 && o.free()
	}
	for _, s := range sizes {
		if s.GPUs > 0 {
			continue
		}
		s.Name = proto.ShapeName(s.VCPUs, s.MemoryGiB)
		var own, bigger []offer
		for _, o := range offers {
			switch {
			case o.GPUs > 0 || !o.free() || !o.hasDisk(disk) || o.VCPUs < s.VCPUs || o.MemoryGiB < s.MemoryGiB:
			case o.VCPUs == s.VCPUs && o.MemoryGiB == s.MemoryGiB:
				own = append(own, o)
			case o.Fits != nil && !slices.Contains(o.Fits, s.Name):
			default:
				bigger = append(bigger, o)
			}
		}
		if len(own) == 0 {
			own = bigger
		}
		free := len(own)
		s.Free, s.DiskGiB, s.MaxDiskGiB = &free, 0, 0
		for i, o := range own {
			if i == 0 || o.DiskGiB < s.DiskGiB {
				s.DiskGiB = o.DiskGiB
			}
			s.MaxDiskGiB = max(s.MaxDiskGiB, o.DiskGiB, o.MaxDiskGiB)
			s.Currency = o.Currency
		}
		cpu = append(cpu, s)
	}
	return cpu, gpu, gpuFree
}

func (s offer) diskFrom() string {
	switch {
	case s.DiskGiB == 0:
		return "-"
	case s.MaxDiskGiB > s.DiskGiB:
		return fmt.Sprintf("from %d GiB", s.DiskGiB)
	}
	return fmt.Sprintf("%d GiB", s.DiskGiB)
}

func sizeRows(sizes []offer, gpu, gpuFree bool, disk int) []tui.Choice {
	var rows []tui.Choice
	for _, s := range sizes {
		price := "-"
		picked := fmt.Sprintf("%s · %d vCPU · %d GiB", s.Name, s.VCPUs, s.MemoryGiB)
		if s.PerHour != nil {
			price = money(s.Currency, *s.PerHour)
			picked += " · " + price + " / hour"
		}
		if !s.free() {
			price = "none free"
			if disk > 0 {
				price = fmt.Sprintf("none with %d GiB", disk)
			}
		}
		rows = append(rows, tui.Choice{Free: s.free(), Picked: picked, Cells: []string{s.Name, fmt.Sprint(s.VCPUs), fmt.Sprintf("%d GiB", s.MemoryGiB), s.diskFrom(), price}})
	}
	if gpu {
		note := "see the list"
		if !gpuFree {
			note = "none free"
		}
		rows = append(rows, tui.Choice{Free: gpuFree, Picked: "GPU machine", Cells: []string{"GPU machine", "-", "-", "-", note}})
	}
	return rows
}

func pickSize(c *config, disk int) *offer {
	offers, listed := offersOn(c)
	if !listed {
		return nil
	}
	sizes, gpu, gpuFree := sizesToPick(gpuSizes(c), offers, disk)
	rows := sizeRows(sizes, gpu, gpuFree, disk)
	if !slices.ContainsFunc(rows, func(r tui.Choice) bool { return r.Free }) {
		if disk > 0 {
			os.Exit(failNext(clierr.Failed, prog+" offers", "no free machine has a disk of %d GiB: leave --disk out, or give one of the disks listed; nothing was created. next: %s offers", disk, prog))
		}
		os.Exit(failNext(clierr.Failed, prog+" offers", "no machine is free now; try later. next: %s offers", prog))
	}
	i := pickRow("Select a size", []string{"SIZE", "vCPU", "MEMORY", "DISK", "PER HOUR"}, rows)
	if i == len(sizes) {
		return pickGPU(c)
	}
	return &sizes[i]
}

func pickRow(title string, header []string, rows []tui.Choice) int {
	i, err := tui.Pick("Machine", title, header, rows)
	if err != nil {
		os.Exit(fail(1, "%v", err))
	}
	if i < 0 {
		fmt.Fprintln(os.Stderr, "Cancelled; nothing was created.")
		os.Exit(130)
	}
	return i
}

// pickGPU asks for one of the GPU machines on offer, in a terminal; it
// stops trajrl when there is none to pick, or when the pick is cancelled.
func pickGPU(c *config) *offer {
	all, listed := offersOn(c)
	if !listed {
		all = gpuSizes(c)
		for i := range all {
			all[i].Currency = billingPrices(c).Currency
		}
	}
	var rows []offer
	free := false
	for _, s := range all {
		if s.GPUs > 0 {
			rows = append(rows, s)
			free = free || s.free()
		}
	}
	list := "offers"
	if !listed {
		list = "sizes"
	}
	switch {
	case len(rows) == 0:
		os.Exit(failNext(clierr.Failed, prog+" "+list, "no GPU machine is offered here now. next: %s %s", prog, list))
	case !free:
		os.Exit(failNext(clierr.Failed, prog+" "+list, "no GPU machine is free now: each is rented whole, to one sandbox; try later. next: %s %s", prog, list))
	}
	return &rows[pickRow("Select a dedicated GPU machine", offerHeader, offerRows(rows))]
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
	return fmt.Sprintf("on that machine only, and gone if it is: the platform makes no backups. Keep your own copy: %s cp %s:/PATH LOCAL", prog, name)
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
	case s.Machine == "" && asked == "" && s.MaxDiskGiB > s.DiskGiB:
		return fmt.Sprintf("at least %d GiB, set by the machine it lands on; it does not grow", s.DiskGiB)
	case s.Machine == "" && asked == "" && s.DiskGiB > 0 && s.GPUs == 0:
		return fmt.Sprintf("%d GiB; it does not grow", s.DiskGiB)
	case s.Machine == "" && asked != "" && s.GPUs == 0:
		return asked + " GiB"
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
	head := fmt.Sprintf("%s · %d vCPU · %d GiB", cmp.Or(s.Machine, s.Name), s.VCPUs, s.MemoryGiB)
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
	if s.Machine == "" {
		pageLine("Machine", "the platform picks a free one; to choose it: "+prog+" offers, then --offer ID")
	}
	pageLine("Data", dataNote(args))
	fmt.Fprintln(os.Stderr)
}

var gpuBilling = []string{
	"a stopped GPU sandbox pays its running price: the machine stays yours",
	"a balance of 24 hours of its price is needed to rent it",
	"removed with its data at once when your balance runs out",
}

// confirmGPU sees that a GPU machine is rented only on purpose: a machine
// is free and the balance pays an hour of it, and the owner has seen its
// price, that it is not confidential, and said yes (on a terminal always at
// its question, -y or not; without one, -y). given is the owner's command
// line, for the one to run again.
func confirmGPU(c *config, args, given []string, s offer, listed, yes bool) []string {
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
	if priced {
		perHour += float64(s.DiskGiB) * prices.DiskGiBPerHour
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
		}
		fmt.Fprintln(os.Stderr, keycmd.NotConfidential)
		fmt.Fprintln(os.Stderr, "Billing: "+strings.Join(gpuBilling, "; ")+".")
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
	case priced:
		line("Price", money(cur, perHour)+" / hour, running or stopped, billed by the second")
	case perr != nil && strings.Contains(perr.Error(), "billing is off"):
		line("Price", "no price applies here (billing is off)")
	default:
		line("Price", "not known: "+errText(perr))
	}
	line("Stopped", gpuBilling[0])
	line("Unpaid", gpuBilling[2])
	line("Delete", "frees the machine; its disk is removed")
	line("Notice", keycmd.NotConfidential)
	if balance != "" {
		line("Balance", balance+"; "+gpuBilling[1])
	} else {
		line("Balance", gpuBilling[1])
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
