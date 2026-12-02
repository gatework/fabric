package numbering

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"go4.org/netipx"

	"github.com/gatework/netops/set"
)

// ErrExhausted reports a pool without a free value.
var ErrExhausted = errors.New("numbering: pool exhausted")

// Lowest returns the lowest value of pool that is not in used.
func Lowest[T set.Integer](pool, used *set.Set[T]) (T, error) {
	free := pool
	if used != nil {
		free = pool.Difference(used)
	}
	v, ok := free.Min()
	if !ok {
		return v, fmt.Errorf("%w: %s", ErrExhausted, pool.Compact())
	}
	return v, nil
}

// Of builds a set from single values.
func Of[T set.Integer](values ...T) *set.Set[T] {
	s := set.New[T]()
	for _, v := range values {
		s.Add(v, v)
	}
	return s
}

// Addresses allocates from one prefix.
type Addresses struct {
	prefix netip.Prefix
	free   []netipx.IPRange // sorted, disjoint; reservations only shrink these ranges
}

// NewAddresses returns a pool over prefix with the given addresses taken.
func NewAddresses(prefix netip.Prefix, used []netip.Addr) (*Addresses, error) {
	if !prefix.IsValid() {
		return nil, fmt.Errorf("numbering: no pool prefix")
	}
	prefix = prefix.Masked()
	var b netipx.IPSetBuilder
	b.AddPrefix(prefix)
	for _, addr := range used {
		if prefix.Contains(addr) {
			b.Remove(addr)
		}
	}
	free, err := b.IPSet()
	if err != nil {
		return nil, err
	}
	return &Addresses{prefix: prefix, free: free.Ranges()}, nil
}

// Host returns the lowest free address after the network address and reserves it.
func (p *Addresses) Host() (netip.Addr, error) {
	for i, r := range p.free {
		addr := r.From()
		if addr == p.prefix.Addr() {
			addr = addr.Next()
		}
		if r.Contains(addr) {
			p.reserve(i, addr, addr)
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
		block := netipx.RangeOfPrefix(sub)
		if block.From() != r.From() {
			next := block.To().Next()
			if !r.Contains(next) {
				continue
			}
			sub = netip.PrefixFrom(next, bits)
			block = netipx.RangeOfPrefix(sub)
		}
		if r.Contains(block.To()) {
			p.reserve(i, block.From(), block.To())
			return sub, nil
		}
	}
	return netip.Prefix{}, fmt.Errorf("%w: no free /%d in %s", ErrExhausted, bits, p.prefix)
}

func (p *Addresses) reserve(i int, first, last netip.Addr) {
	r := p.free[i]
	switch {
	case first == r.From() && last == r.To():
		p.free = slices.Delete(p.free, i, i+1)
	case first == r.From():
		p.free[i] = netipx.IPRangeFrom(last.Next(), r.To())
	case last == r.To():
		p.free[i] = netipx.IPRangeFrom(r.From(), first.Prev())
	default:
		p.free[i] = netipx.IPRangeFrom(r.From(), first.Prev())
		p.free = slices.Insert(p.free, i+1, netipx.IPRangeFrom(last.Next(), r.To()))
	}
}

// LinkEnds returns the two usable addresses of a /31 or /30 link subnet.
func LinkEnds(sub netip.Prefix) (netip.Prefix, netip.Prefix) {
	first := sub.Addr()
	if sub.Bits() == 30 {
		first = first.Next()
	}
	return netip.PrefixFrom(first, sub.Bits()), netip.PrefixFrom(first.Next(), sub.Bits())
}
