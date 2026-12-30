// Encoding, rules and validity of every transaction type.

package transaction

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"io"
	"reflect"
	"testing"

	"galben.org/node/internal/identity"
	"galben.org/node/internal/monetary"
	"galben.org/node/internal/protocol"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func examples(k identity.PublicKey) []Transaction {
	one := monetary.Amount{15: 1}

	r := Recipient{identity.Address{1}, minimumPayment}
	rs := []Recipient{r, {identity.Address{2}, minimumPayment}}
	return []Transaction{
		must(NewTransfer(123, 1234, k, r, one)), must(NewFeePayment(Recipient{RecipientAddress: r.RecipientAddress})),
		must(NewBlockSubsidy(r)), must(NewStakeDeposit(k, one, one)), must(NewGenesisIssuance()),
		must(NewGenesisWithdrawal(123, 1234, [HashSize]byte{3}, r)),
		must(NewBatchTransfer(123, 1234, k, rs, one)),
	}
}

func TestAllTransactions(t *testing.T) {
	sk := must(identity.GenerateKey())
	pk := sk.PublicKey()
	ctx := Context{ChainID: [32]byte{9}, PreviousBlockHash: [64]byte{8}, PublicKey: identity.PublicKey{7}, ActivationTimestamp: 300}
	txs := examples(pk)
	sizes := []int{7317, 66, 66, 7253, 34, 130, 7383}
	if got := must(TotalFees(txs)); got != (monetary.Amount{15: 3}) {
		t.Fatal(got)
	}
	for i, tx := range txs {
		kind := []byte{1, 2, 3, 4, 5, 6, 8}[i]
		id := must(ctx.Hash(tx))
		signed := kind == 1 || kind == 4 || kind >= 7
		if signed {
			if err := ctx.Sign(tx, sk); err != nil {
				t.Fatal(err)
			}
			if must(ctx.Hash(tx)) != id {
				t.Fatal("signature changed identifier")
			}
			if err := ctx.Verify(tx, pk); err != nil {
				t.Fatal(err)
			}
			altered := ctx
			altered.ChainID[0]++
			if altered.Verify(tx, pk) == nil {
				t.Fatal("wrong network")
			}
		} else if ctx.Sign(tx, sk) != ErrUnsigned {
			t.Fatal("unsigned type", kind)
		}
		wire := must(Marshal(tx))
		if len(wire) != sizes[i] || wire[0] != 1 || wire[1] != kind {
			t.Fatal(kind, len(wire))
		}
		if kind == 1 || kind == 6 || kind == 8 {
			if binary.BigEndian.Uint64(wire[10:18]) != 1234 {
				t.Fatal("validity offset")
			}
			changed := bytes.Clone(wire)
			changed[17] ^= 1
			altered := must(Unmarshal(changed))
			if must(ctx.Hash(altered)) == id || signed && ctx.Verify(altered, pk) == nil {
				t.Fatal("unbound validity")
			}
		}
		decoded := must(Unmarshal(wire))
		if !reflect.DeepEqual(decoded, tx) {
			t.Fatal("round trip", kind)
		}
		if signed && ctx.Verify(decoded, pk) != nil {
			t.Fatal("decoded signature", kind)
		}
		end := len(wire)
		if signed {
			end -= 4627
		}
		var preimage []byte
		if kind != 2 && kind != 3 {
			preimage = append(preimage, ctx.ChainID[:]...)
		}
		if kind == 4 {
			preimage = append(preimage, ctx.PreviousBlockHash[:]...)
			preimage = append(preimage, ctx.PublicKey[:]...)
		}
		preimage = append(preimage, wire[:end]...)
		if kind >= 2 && kind <= 4 {
			preimage = binary.BigEndian.AppendUint64(preimage, 300)
		}
		if sha3.Sum384(preimage) != id {
			t.Fatal("identifier", kind)
		}
		if !bytes.Equal(must(ctx.MerkleData(tx)), bytes.Join([][]byte{wire[:end], id[:], wire[end:]}, nil)) {
			t.Fatal("Merkle data", kind)
		}
		for _, invalid := range [][]byte{wire[:len(wire)-1], append(bytes.Clone(wire), 0), {2, kind}, {1, 0xff}} {
			if _, err := Unmarshal(invalid); err == nil {
				t.Fatal("malformed frame", kind)
			}
		}
		if signed {
			wire[len(wire)-1] ^= 1
			if ctx.Verify(must(Unmarshal(wire)), pk) == nil {
				t.Fatal("altered signature", kind)
			}
		}
	}
	deposit := txs[3]
	changed := ctx
	changed.ActivationTimestamp++
	if must(changed.Hash(deposit)) == must(ctx.Hash(deposit)) || changed.Verify(deposit, pk) != nil {
		t.Fatal("activation binding")
	}
	changed.PreviousBlockHash[0]++
	if changed.Verify(deposit, pk) == nil {
		t.Fatal("parent binding")
	}
	changed = ctx
	changed.PublicKey[0]++
	if changed.Verify(deposit, pk) == nil {
		t.Fatal("producer binding")
	}
}

func TestRules(t *testing.T) {
	for _, tc := range []struct {
		fee string
		ok  bool
	}{{"0", false}, {"0.00000001", true}, {"0.00010000", true}, {"0.00010001", false}} {
		if ValidFee(must(monetary.ParseGLB(tc.fee))) != tc.ok {
			t.Fatal(tc)
		}
	}
	txs := examples(identity.PublicKey{1})
	const earliest = 123 - protocol.MaxFutureTimestamp
	if ValidateStandalone(txs[0], earliest, 1) != nil || ValidateStandalone(txs[0], earliest-1, 1) == nil || ValidateStandalone(txs[1], 200, 1) == nil {
		t.Fatal("clock limit")
	}
	if ValidateInBlock(txs[5], 122, 1) == nil || ValidateInBlock(txs[5], 123, 1) != nil {
		t.Fatal("block timestamp")
	}
	tx := txs[6].(*BatchTransfer)
	wire := must(Marshal(tx))
	for _, count := range []uint16{0, 1, 101, 65535} {
		binary.BigEndian.PutUint16(wire[2610:], count)
		if _, err := Unmarshal(wire); err == nil {
			t.Fatal(count)
		}
	}
	tx.Recipients[1] = tx.Recipients[0]
	if ValidateBasic(tx) != ErrPayment {
		t.Fatal("duplicate recipient")
	}
	tx.Recipients[1].RecipientAddress = identity.DeriveAddress(tx.SenderPublicKey)
	if ValidateBasic(tx) != ErrPayment {
		t.Fatal("self payment")
	}
	var nilTx *Transfer
	if ValidateBasic(nilTx) == nil {
		t.Fatal("nil transaction")
	}
	rs := make([]Recipient, 100)
	for i := range rs {
		rs[i] = Recipient{identity.Address{byte(i + 1)}, minimumPayment}
	}
	batch := must(NewBatchTransfer(1, 1, identity.PublicKey{1}, rs, monetary.Amount{15: 1}))
	rs[0] = Recipient{}
	if len(must(Marshal(batch))) != 13655 {
		t.Fatal("batch size or aliasing")
	}
}

func TestMinimumPayment(t *testing.T) {
	key := identity.PublicKey{1}
	one := monetary.Amount{15: 1}
	if minimumPayment != must(monetary.ParseGLB("0.0001")) {
		t.Fatal(minimumPayment)
	}
	below := must(minimumPayment.Sub(one))
	recipients := func(n int, last monetary.Amount) []Recipient {
		rs := make([]Recipient, n)
		for i := range rs {
			rs[i] = Recipient{identity.Address{byte(i + 1)}, minimumPayment}
		}
		rs[n-1].Amount = last
		return rs
	}
	for _, tc := range []struct {
		amount monetary.Amount
		want   error
	}{{one, ErrPayment}, {below, ErrPayment}, {minimumPayment, nil}, {monetary.Amount{0: 1}, nil}} {
		r := Recipient{identity.Address{1}, tc.amount}
		if _, err := NewTransfer(0, 1, key, r, one); err != tc.want {
			t.Fatal("transfer", tc.amount, err)
		}
		for _, n := range []int{MinBatchRecipients, MaxRecipientsPerTransaction} {
			if _, err := NewBatchTransfer(0, 1, key, recipients(n, tc.amount), one); err != tc.want {
				t.Fatal("batch", n, tc.amount, err)
			}
		}
		if _, err := NewGenesisWithdrawal(0, 1, [HashSize]byte{1}, r); err != tc.want {
			t.Fatal("withdrawal", tc.amount, err)
		}
	}
	// A received frame follows the same rule.
	wire := must(Marshal(must(NewGenesisWithdrawal(0, 1, [HashSize]byte{1}, Recipient{identity.Address{1}, minimumPayment}))))
	copy(wire[len(wire)-monetary.AmountSize:], below[:])
	if _, err := Unmarshal(wire); err != ErrPayment {
		t.Fatal("decoded payment below the minimum", err)
	}
	// A block without fees and a small stake deposit stay valid.
	must(NewFeePayment(Recipient{RecipientAddress: identity.Address{1}}))
	must(NewBlockSubsidy(Recipient{identity.Address{1}, one}))
	must(NewStakeDeposit(key, one, one))
}

func TestPrefixLen(t *testing.T) {
	rs := make([]Recipient, MaxRecipientsPerTransaction)
	for i := range rs {
		rs[i] = Recipient{identity.Address{byte(i + 1)}, minimumPayment}
	}
	key := identity.PublicKey{1}
	txs := append(examples(key), must(NewBatchTransfer(1, 1, key, rs, monetary.Amount{15: 1})))
	for _, tx := range txs {
		wire := must(Marshal(tx))
		for _, data := range [][]byte{wire, append(bytes.Clone(wire), 0xff)} {
			_, want, err := DecodePrefix(data)
			if n, e := PrefixLen(data); e != nil || err != nil || n != want || n != len(wire) {
				t.Fatal("prefix size", tx.TypeCode(), n, want, e, err)
			}
		}
		for _, n := range []int{0, 1, PrefixSize, len(wire) - 1} {
			if size, err := PrefixLen(wire[:n]); size != 0 || err != io.ErrUnexpectedEOF {
				t.Fatal("truncated prefix", tx.TypeCode(), n, size, err)
			}
		}
		for _, prefix := range [][2]byte{{0, wire[1]}, {2, wire[1]}, {1, 0}, {1, 7}, {1, 9}} {
			changed := bytes.Clone(wire)
			copy(changed, prefix[:])
			if size, err := PrefixLen(changed); size != 0 || err != ErrFormat {
				t.Fatal("version or type", prefix, size, err)
			}
		}
	}
	batch := append(must(Marshal(txs[len(txs)-1])), make([]byte, RecipientSize)...)
	offset := PrefixSize + TimestampSize + ValidUntilHeightSize + identity.PublicKeySize
	for _, count := range []uint16{0, 1, 101, 65535} {
		binary.BigEndian.PutUint16(batch[offset:], count)
		if size, err := PrefixLen(batch); size != 0 || err != ErrFormat {
			t.Fatal("recipient count", count, size, err)
		}
	}
}

func FuzzDecode(f *testing.F) {
	for _, tx := range examples(identity.PublicKey{1}) {
		wire := must(Marshal(tx))
		f.Add(wire)
		f.Add(wire[:len(wire)-1])
		f.Add(append(bytes.Clone(wire), 0))
	}
	f.Add([]byte{})
	f.Add([]byte{1, 0xff})
	f.Fuzz(func(t *testing.T, data []byte) {
		tx, err := Unmarshal(data)
		if err == nil && !bytes.Equal(must(Marshal(tx)), data) {
			t.Fatal("non-canonical encoding")
		}
		prefix, n, prefixErr := DecodePrefix(data)
		if size, sizeErr := PrefixLen(data); prefixErr == nil && (sizeErr != nil || size != n) {
			t.Fatal("inconsistent prefix size")
		}
		if prefixErr != nil {
			if prefix != nil || n != 0 || err == nil {
				t.Fatal("inconsistent rejected prefix")
			}
			return
		}
		if n <= 0 || n > len(data) || !bytes.Equal(must(Marshal(prefix)), data[:n]) {
			t.Fatal("non-canonical prefix")
		}
		if (err == nil) != (n == len(data)) {
			t.Fatal("inconsistent complete frame")
		}
	})
}

func TestValidity(t *testing.T) {
	for _, tc := range []struct {
		h, u uint64
		err  error
	}{{100, 99, ErrValidity}, {100, 100, nil}, {100, 2115, nil}, {100, 2116, ErrNotYetEligible}, {0, 1, ErrValidity}, {^uint64(0), ^uint64(0), nil}} {
		if err := CheckValidity(tc.h, tc.u); err != tc.err {
			t.Fatal(tc, err)
		}
	}
	if !errors.Is(ErrNotYetEligible, ErrValidity) {
		t.Fatal("early transactions must match the general error")
	}
	for _, code := range []byte{7, 9} {
		if _, err := Unmarshal(append([]byte{1, code}, make([]byte, 15000)...)); err == nil {
			t.Fatal(code)
		}
	}
}
