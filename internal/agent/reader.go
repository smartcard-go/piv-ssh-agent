package agent

import (
	"context"
	"errors"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/pcsc"
)

// ResolveReader resolves a reader selector against the currently attached PC/SC
// readers.
//
// An empty selector returns ("", false, nil), meaning the agent monitors all
// readers. A numeric index selector resolves immediately against the current
// reader snapshot (returning [clierr.ErrNoCard] when no readers are attached or
// a [clierr.UsageError] when out of range). A non-numeric selector matches an
// exact reader name first, then a unique case-insensitive substring; ambiguous
// matches fail immediately with a [clierr.UsageError], while zero matches
// return ("", false, nil) so the agent waits for a matching reader to attach.
func ResolveReader(ctx context.Context, selector string) (pinned pcsc.Reader, resolved bool, err error) {
	selector = strings.TrimSpace(selector)
	if selector == "" {
		return "", false, nil
	}
	_, numErr := strconv.Atoi(selector)
	isRangeErr := errors.Is(numErr, strconv.ErrRange)
	isNumeric := numErr == nil || isRangeErr

	rs, err := pcsc.ReadersContext(ctx)
	switch {
	case err == nil:
	case errors.Is(err, pcsc.ErrNoReadersAvailable):
		rs = nil
	case runtime.GOOS == "darwin" && !isNumeric && (errors.Is(err, pcsc.ErrNoService) || errors.Is(err, pcsc.ErrServiceStopped)):
		rs = nil
	default:
		return "", false, err
	}

	names := make([]string, len(rs))
	for i, r := range rs {
		names[i] = string(r)
	}

	if isRangeErr {
		if len(names) == 0 {
			return "", false, clierr.Explain("no smartcard readers attached", clierr.ErrNoCard)
		}
		if slices.Contains(names, selector) {
			return pcsc.Reader(selector), true, nil
		}
		return "", false, clierr.Usage("no reader %s (valid range: 0..%d)", selector, len(names)-1)
	}

	if isNumeric {
		matched, err := cobrax.SelectReader(names, selector)
		if err != nil {
			return "", false, err
		}
		return pcsc.Reader(matched), true, nil
	}

	if len(names) == 0 {
		return "", false, nil
	}
	if slices.Contains(names, selector) {
		return pcsc.Reader(selector), true, nil
	}
	lower := strings.ToLower(selector)
	var matches []string
	for _, name := range names {
		if strings.Contains(strings.ToLower(name), lower) {
			matches = append(matches, name)
		}
	}
	switch len(matches) {
	case 0:
		return "", false, nil
	case 1:
		return pcsc.Reader(matches[0]), true, nil
	default:
		return "", false, clierr.Usage("%q matches multiple readers: %s", selector, strings.Join(matches, ", "))
	}
}
