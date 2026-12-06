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

// sizeOffer is one entry of the entry point's "sizes --json".
type sizeOffer struct {
	Name      string   `json:"name"`
	VCPUs     int      `json:"vcpus"`
	MemoryGiB int      `json:"memory_gib"`
	GPUs      int      `json:"gpus"`
	GPUModel  string   `json:"gpu_model"`
	Free      *int     `json:"free"`
	PerHour   *float64 `json:"per_hour"`
}

// vramGB is the memory of one GPU of each model, in GB.
var vramGB = map[string]int{"h100": 80, "h800": 80, "h200": 141, "h20": 96, "b200": 180, "b300": 288}

func (s sizeOffer) title() string {
	m := strings.ToUpper(s.GPUModel)
	if _, ok := vramGB[s.GPUModel]; ok {
		m = "NVIDIA " + m
	}
	return fmt.Sprintf("%d × %s", s.GPUs, m)
}

func (s sizeOffer) vram() string {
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
func gpuSizes(c *config) []sizeOffer {
	out, err := entryOutput(c, "sizes", "--json")
	var all []sizeOffer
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

// pickGPU asks for one of the GPU sizes on offer, in a terminal; it stops
// trajrl when there is none to pick, or when the pick is cancelled.
func pickGPU(c *config) sizeOffer {
	var gpus []sizeOffer
	free := false
	for _, s := range gpuSizes(c) {
		if s.GPUs > 0 {
			gpus = append(gpus, s)
			free = free || s.Free == nil || *s.Free > 0
		}
	}
	switch {
	case len(gpus) == 0:
		os.Exit(failNext(clierr.Failed, prog+" sizes", "no GPU machine is offered here now. next: %s sizes", prog))
	case !free:
		os.Exit(failNext(clierr.Failed, prog+" sizes", "no GPU machine is free now: each is rented whole, to one sandbox; try later. next: %s sizes", prog))
	}
	i, err := tui.PickGPU(gpuRows(gpus, billingPrices(c).Currency))
	if err != nil {
		os.Exit(fail(1, "%v", err))
	}
	if i < 0 {
		fmt.Fprintln(os.Stderr, "Cancelled; nothing was created.")
		os.Exit(130)
	}
	return gpus[i]
}

func gpuRows(gpus []sizeOffer, cur string) []tui.GPUChoice {
	rows := make([]tui.GPUChoice, len(gpus))
	for i, s := range gpus {
		shape := fmt.Sprintf("%d vCPU · %d GiB · Dedicated machine", s.VCPUs, s.MemoryGiB)
		if v := s.vram(); v != "" {
			shape = v + " · " + shape
		}
		r := tui.GPUChoice{Title: s.title(), Shape: shape, Free: s.Free == nil || *s.Free > 0, Offer: "None free now"}
		if s.PerHour != nil {
			r.Price = money(cur, *s.PerHour) + " / hour"
		}
		if r.Free {
			r.Offer = "available"
			if s.Free != nil {
				r.Offer = fmt.Sprintf("%d available", *s.Free)
			}
			if r.Price != "" {
				r.Offer += " · " + r.Price
			}
		}
		rows[i] = r
	}
	return rows
}

// gpuOffer is size's entry among the platform's GPU sizes, and whether it
// is listed there; a size not listed is known by its name alone.
func gpuOffer(c *config, size string) (sizeOffer, bool) {
	for _, s := range gpuSizes(c) {
		if s.Name == size && s.GPUs > 0 {
			return s, true
		}
	}
	return sizeOffer{Name: size, GPUs: proto.SizeGPUs(size), GPUModel: proto.SizeModel(size)}, false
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

// confirmGPU sees that a GPU machine is rented only on purpose: a launch
// policy for it is accepted, a machine is free and the balance pays an
// hour of it, and the owner has seen its price and said yes (on a terminal
// always at its question, -y or not; without one, -y). given is the owner's command line, for the one to run again.
func confirmGPU(c *config, args, given []string, s sizeOffer, listed, yes bool) []string {
	gpuPolicy(args, s)
	if listed && s.Free != nil && *s.Free == 0 {
		os.Exit(failNext(clierr.Failed, prog+" sizes", "no %s machine is free now: each is rented whole, to one sandbox; try later. next: %s sizes", s.Name, prog))
	}
	asJSON := clierr.WantsJSON(args[1:])
	if interactive() && !asJSON {
		yes = false
	} else if !yes {
		again := prog + " " + shellJoin(given) + " -y"
		os.Exit(failNext(clierr.NeedsOwner, again, "%s is a whole GPU machine, rented by the hour: without a terminal to confirm on, it is rented only with -y: %s (%s sizes shows its price)", s.Name, again, prog))
	}

	var prices priceList
	perHour, priced := 0.0, false
	if listed {
		prices = *billingPrices(c)
		perHour, priced = prices.SizePerHour[s.Name]
		if !priced && s.PerHour != nil {
			perHour, priced = *s.PerHour, true
		}
	}
	cur := prices.Currency
	balance := ""
	if priced && perHour > 0 {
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
			os.Exit(failNext(clierr.Failed, prog+" billing", "your balance could not be read (%v), so it is not known to pay an hour of %s (%s): nothing was rented; try again. next: %s billing", err, s.Name, money(cur, perHour), prog))
		}
		if err == nil {
			if cur == "" {
				cur = bill.Currency
			}
			hours, ok := afford(bill.Balance, perHour, bill.BurnPerHour)
			if !ok {
				with := ""
				if bill.BurnPerHour > 0 {
					with = fmt.Sprintf(" with what runs now (%s / hour)", money(cur, bill.BurnPerHour))
				}
				os.Exit(failNext(clierr.Failed, prog+" billing", "your balance, %s, is less than one hour of %s (%s)%s: add credit first (%s billing topup AMOUNT). next: %s billing", money(cur, bill.Balance), s.Name, money(cur, perHour), with, prog, prog))
			}
			balance = fmt.Sprintf("%s prepaid · %s at this rate", money(cur, bill.Balance), aboutHours(hours))
			if bill.BurnPerHour > 0 {
				balance += fmt.Sprintf(" with what runs now (%s / hour)", money(cur, bill.BurnPerHour))
			}
			if yes {
				balance = fmt.Sprintf("balance %s, %s", money(cur, bill.Balance), aboutHours(hours))
			}
		}
	}

	if yes {
		if !asJSON {
			sum := fmt.Sprintf("Renting %s (%s)", s.Name, s.title())
			switch {
			case !listed:
				sum += " · price not known: it is not among " + prog + " sizes"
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
		return append(args, "--gpu-confirmed")
	}

	res := fmt.Sprintf("%d GPUs", s.GPUs)
	if v := s.vram(); v != "" {
		res += " (" + v + ")"
	}
	if s.VCPUs > 0 {
		res += fmt.Sprintf(" · %d vCPU · %d GiB", s.VCPUs, s.MemoryGiB)
	}
	disk := "the platform's default"
	if d := newLine(args).EntryValue("disk"); d != "" {
		disk = d + " GiB"
	}
	res += " · disk: " + disk
	line := func(k, v string) { fmt.Fprintf(os.Stderr, "  %-10s %s\n", k, v) }
	fmt.Fprintf(os.Stderr, "\n%s · dedicated machine (%s)\n", s.title(), s.Name)
	line("Resources", res)
	perr := prices.err
	switch {
	case !listed:
		line("Price", "not known: "+s.Name+" is not among "+prog+" sizes; whether a machine is free is not known either")
		line("Stopped", "the machine stays yours")
	case priced:
		line("Price", money(cur, perHour)+" / hour while it runs, billed by the second")
		stopped := "the machine stays yours"
		if perr == nil {
			stopped += "; disk " + money(cur, prices.DiskGiBPerHour*730) + " per GiB-month"
			if p, ok := prices.StoppedPerHour[s.Name]; ok {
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
func gpuPolicy(args []string, s sizeOffer) {
	files := newLine(args).Own("policy")
	if len(files) == 0 {
		files, _ = policies()
	}
	for _, f := range files {
		if p, err := attest.LoadPolicy(f); err == nil && p.GPUs == s.GPUs && strings.EqualFold(p.GPUModel, s.GPUModel) {
			return
		}
	}
	os.Exit(failNext(clierr.Failed, prog+" policy add FILE", "no launch policy you accept is for %s (%d × %s GPUs): its unlock would be refused, so nothing was rented. Add the policy for it with %s policy add FILE, or give -policy FILE", s.Name, s.GPUs, s.GPUModel, prog))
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
