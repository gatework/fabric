package numbering

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/gatework/netops/v2/set"
	"github.com/gatework/netops/v2/set/ipset"
)

// ErrExhausted reports a pool without a free value.
var ErrExhausted = errors.New("numbering: pool exhausted")

// Lowest returns the lowest value of pool that is not in used.
// Pass an empty set when no numbers have been allocated.
func Lowest[T set.Integer](pool, used set.Set[T]) (T, error) {
	v, ok := pool.Difference(used).Min()
	if !ok {
		return v, fmt.Errorf("%w: %s", ErrExhausted, pool.Compact())
	}
	return v, nil
}

// Of builds a set from single values.
func Of[T set.Integer](values ...T) set.Set[T] {
	var b set.Builder[T]
	for _, v := range values {
		b.Add(v, v)
	}
	return b.Build()
}

// Addresses allocates from one prefix.
type Addresses struct {
	prefix netip.Prefix
	free   []ipset.Range // sorted, disjoint; reservations only shrink these ranges
}

// NewAddresses returns a pool over prefix with the given addresses taken.
func NewAddresses(prefix netip.Prefix, used []netip.Addr) (*Addresses, error) {
	if !prefix.IsValid() {
		return nil, fmt.Errorf("numbering: no pool prefix")
	}
	prefix = prefix.Masked()
	pool, err := ipset.New(prefix)
	if err != nil {
		return nil, err
	}
	var b ipset.Builder
	for _, addr := range used {
		if prefix.Contains(addr) {
			b.AddAddr(addr)
		}
	}
	occupied, err := b.Build()
	if err != nil {
		return nil, err
	}
	return &Addresses{prefix: prefix, free: pool.Difference(occupied).Ranges()}, nil
}

// Host returns the lowest free address after the network address and reserves it.
func (p *Addresses) Host() (netip.Addr, error) {
	for i, r := range p.free {
		addr := r.From()
		if addr == p.prefix.Addr() {
			addr = addr.Next()
		}
		if r.Contains(addr) {
			if err := p.reserve(i, addr, addr); err != nil {
				return netip.Addr{}, err
			}
			return addr, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("%w: %s", ErrExhausted, p.prefix)
}

// Subnet reserves the lowest free aligned prefix without enumerating its hosts.
func (p *Addresses) Subnet(bits int) (netip.Prefix, error) {
	if bits < p.prefix.Bits() || bits > p.prefix.Addr().BitLen() {
		return netip.Prefix{}, fmt.Errorf("numbering: /%d does not fit %s", bits, p.prefix)
	}
	for i, r := range p.free {
		sub := netip.PrefixFrom(r.From(), bits).Masked()
		block, err := ipset.RangeOfPrefix(sub)
		if err != nil {
			return netip.Prefix{}, err
		}
		if block.From() != r.From() {
			next := block.To().Next()
			if !r.Contains(next) {
				continue
			}
			sub = netip.PrefixFrom(next, bits)
			block, err = ipset.RangeOfPrefix(sub)
			if err != nil {
				return netip.Prefix{}, err
			}
		}
		if r.Contains(block.To()) {
			if err := p.reserve(i, block.From(), block.To()); err != nil {
				return netip.Prefix{}, err
			}
			return sub, nil
		}
	}
	return netip.Prefix{}, fmt.Errorf("%w: no free /%d in %s", ErrExhausted, bits, p.prefix)
}

// reserve removes a block inside a single free range. Compute both
// remainders before changing the pool, including at address-family edges.
func (p *Addresses) reserve(i int, first, last netip.Addr) error {
	r := p.free[i]
	var parts [2]ipset.Range
	remaining := parts[:0]
	if r.From().Less(first) {
		left, err := ipset.NewRange(r.From(), first.Prev())
		if err != nil {
			return err
		}
		remaining = append(remaining, left)
	}
	if last.Less(r.To()) {
		right, err := ipset.NewRange(last.Next(), r.To())
		if err != nil {
			return err
		}
		remaining = append(remaining, right)
	}
	p.free = slices.Replace(p.free, i, i+1, remaining...)
	return nil
}

// LinkEnds returns the two usable addresses of a /31 or /30 link subnet.
func LinkEnds(sub netip.Prefix) (netip.Prefix, netip.Prefix) {
	first := sub.Addr()
	if sub.Bits() == 30 {
		first = first.Next()
	}
	return netip.PrefixFrom(first, sub.Bits()), netip.PrefixFrom(first.Next(), sub.Bits())
}
