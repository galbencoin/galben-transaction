// Boundaries of decoding, replacement and constructors.

package transaction

import (
	"bytes"
	"errors"
	"io"
	"reflect"
	"testing"

	"galben.org/node/internal/identity"
	"galben.org/node/internal/monetary"
	"galben.org/node/internal/protocol"
)

func TestDecodePrefixBoundaries(t *testing.T) {
	txs := examples(identity.PublicKey{1})
	var stream []byte
	for _, tx := range txs {
		stream = append(stream, must(Marshal(tx))...)
	}
	for _, want := range txs {
		wire := must(Marshal(want))
		for n := 0; n < len(wire); n++ {
			if tx, consumed, err := DecodePrefix(wire[:n]); tx != nil || consumed != 0 || !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("type %d, truncated at %d: consumed=%d err=%v", want.TypeCode(), n, consumed, err)
			}
		}
		got, n, err := DecodePrefix(stream)
		if err != nil || n != len(wire) || !reflect.DeepEqual(got, want) {
			t.Fatalf("type %d: consumed=%d err=%v", want.TypeCode(), n, err)
		}
		if len(stream) > n {
			if _, err := Unmarshal(stream); !errors.Is(err, protocol.ErrTrailingData) {
				t.Fatal("accepted trailing entries", err)
			}
		}
		clear(stream[:n])
		if !reflect.DeepEqual(got, want) {
			t.Fatal("decoded transaction aliases the input")
		}
		stream = stream[n:]
	}
	if len(stream) != 0 {
		t.Fatal("unconsumed stream")
	}
}

func TestSamePaymentReplacement(t *testing.T) {
	for _, tx := range examples(identity.PublicKey{1}) {
		wire := must(Marshal(tx))
		if tx.TypeCode() != TypeTransfer && tx.TypeCode() != TypeBatchTransfer {
			if SamePayment(wire, wire) {
				t.Fatal("non-replaceable type", tx.TypeCode())
			}
			continue
		}
		changed := bytes.Clone(wire)
		fee := len(wire) - identity.SignatureSize - monetary.AmountSize
		changed[fee+monetary.AmountSize-1] = 2
		changed[len(changed)-1] ^= 1
		if _, err := Unmarshal(changed); err != nil {
			t.Fatal(err)
		}
		if !SamePayment(wire, changed) || !SamePayment(changed, wire) {
			t.Fatal("fee or signature replacement rejected", tx.TypeCode())
		}
		for _, offset := range []int{2, 10, 18, fee - 1} {
			other := bytes.Clone(changed)
			other[offset] ^= 2
			if _, err := Unmarshal(other); err != nil {
				t.Fatal("invalid test payment", err)
			}
			if SamePayment(wire, other) {
				t.Fatal("payment field ignored", tx.TypeCode(), offset)
			}
		}
		if SamePayment(wire, nil) || SamePayment(wire, wire[:len(wire)-1]) {
			t.Fatal("accepted different lengths")
		}
	}
}

func TestSigningDataAndWrongKey(t *testing.T) {
	key := must(identity.GenerateKey())
	other := must(identity.GenerateKey())
	ctx := Context{ChainID: [32]byte{1}, PreviousBlockHash: [64]byte{2}, PublicKey: other.PublicKey(), ActivationTimestamp: 300}
	for _, tx := range examples(key.PublicKey()) {
		wire := must(Marshal(tx))
		msg, domain, err := ctx.SigningData(tx)
		switch tx.TypeCode() {
		case TypeTransfer, TypeBatchTransfer, TypeStakeDeposit:
			want := append([]byte(nil), ctx.ChainID[:]...)
			wantDomain := identity.MonetaryTransferContext
			if tx.TypeCode() == TypeStakeDeposit {
				want = append(want, ctx.PreviousBlockHash[:]...)
				want = append(want, ctx.PublicKey[:]...)
				wantDomain = identity.StakeDepositContext
			}
			want = append(want, wire[:len(wire)-identity.SignatureSize]...)
			if err != nil || !bytes.Equal(msg, want) || domain != wantDomain {
				t.Fatal("wrong signing data", tx.TypeCode(), err)
			}
			if err := ctx.Sign(tx, key); err != nil {
				t.Fatal(err)
			}
			signed := must(Marshal(tx))
			if err := ctx.Sign(tx, other); !errors.Is(err, identity.ErrSignature) {
				t.Fatal("wrong signing key", err)
			}
			if !bytes.Equal(signed, must(Marshal(tx))) || ctx.Verify(tx, key.PublicKey()) != nil {
				t.Fatal("failed signing changed the transaction")
			}
			if err := ctx.Verify(tx, other.PublicKey()); !errors.Is(err, identity.ErrSignature) {
				t.Fatal("wrong verification key", err)
			}
		default:
			if !errors.Is(err, ErrUnsigned) || msg != nil || domain != "" || !errors.Is(ctx.Verify(tx, key.PublicKey()), ErrUnsigned) {
				t.Fatal("unsigned transaction", tx.TypeCode(), err)
			}
		}
	}
}

func TestBasicAndConstructorErrors(t *testing.T) {
	key := identity.PublicKey{1}
	one := monetary.Amount{15: 1}
	zero := monetary.Amount{}
	addr := identity.Address{1}
	r := Recipient{addr, minimumPayment}
	self := Recipient{identity.DeriveAddress(key), minimumPayment}
	for _, tc := range []struct {
		name string
		make func() (Transaction, error)
		err  error
	}{
		{"transfer zero amount", func() (Transaction, error) { return NewTransfer(0, 1, key, Recipient{addr, zero}, one) }, ErrPayment},
		{"transfer self", func() (Transaction, error) { return NewTransfer(0, 1, key, self, one) }, ErrPayment},
		{"transfer fee", func() (Transaction, error) { return NewTransfer(0, 1, key, r, zero) }, ErrFee},
		{"batch too small", func() (Transaction, error) { return NewBatchTransfer(0, 1, key, []Recipient{r}, one) }, ErrFormat},
		{"batch too large", func() (Transaction, error) { return NewBatchTransfer(0, 1, key, make([]Recipient, 101), one) }, ErrFormat},
		{"transfer null recipient", func() (Transaction, error) { return NewTransfer(0, 1, key, Recipient{Amount: minimumPayment}, one) }, ErrPayment},
		{"batch null recipient", func() (Transaction, error) {
			return NewBatchTransfer(0, 1, key, []Recipient{r, {Amount: minimumPayment}}, one)
		}, ErrPayment},
		{"batch duplicate", func() (Transaction, error) { return NewBatchTransfer(0, 1, key, []Recipient{r, r}, one) }, ErrPayment},
		{"stake zero", func() (Transaction, error) { return NewStakeDeposit(key, zero, one) }, ErrPayment},
		{"stake fee", func() (Transaction, error) { return NewStakeDeposit(key, one, zero) }, ErrFee},
		{"fee address", func() (Transaction, error) { return NewFeePayment(Recipient{}) }, identity.ErrAddress},
		{"subsidy zero", func() (Transaction, error) { return NewBlockSubsidy(Recipient{addr, zero}) }, ErrPayment},
		{"subsidy null address", func() (Transaction, error) { return NewBlockSubsidy(Recipient{Amount: one}) }, ErrPayment},
		{"withdrawal zero", func() (Transaction, error) {
			return NewGenesisWithdrawal(0, 1, [HashSize]byte{1}, Recipient{addr, zero})
		}, ErrPayment},
		{"withdrawal null address", func() (Transaction, error) {
			return NewGenesisWithdrawal(0, 1, [HashSize]byte{1}, Recipient{Amount: minimumPayment})
		}, ErrPayment},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := tc.make()
			if !errors.Is(err, tc.err) || !reflect.ValueOf(tx).IsNil() {
				t.Fatal("constructor did not reject invalid input", err)
			}
		})
	}
	issuance := must(NewGenesisIssuance())
	for _, change := range []func(monetary.Amount) (monetary.Amount, error){one.Add, func(a monetary.Amount) (monetary.Amount, error) { return a.Sub(one) }} {
		altered := *issuance
		altered.Amount = must(change(issuance.Amount))
		if ValidateBasic(&altered) != ErrPayment {
			t.Fatal("inexact issuance amount", altered.Amount)
		}
	}
	ctx := Context{}
	for _, tx := range []Transaction{nil, (*Transfer)(nil), (*BatchTransfer)(nil), (*StakeDeposit)(nil), (*GenesisIssuance)(nil), (*GenesisWithdrawal)(nil), (*FeePayment)(nil), (*BlockSubsidy)(nil), &Transfer{}, &BatchTransfer{Version: Version, Type: TypeBatchTransfer, RecipientCount: 2}} {
		if !errors.Is(ValidateBasic(tx), ErrFormat) {
			t.Fatal("invalid transaction accepted", tx)
		}
		if _, err := Marshal(tx); !errors.Is(err, ErrFormat) {
			t.Fatal(err)
		}
		if _, err := ctx.Hash(tx); !errors.Is(err, ErrFormat) {
			t.Fatal(err)
		}
		if _, _, err := ctx.SigningData(tx); !errors.Is(err, ErrFormat) {
			t.Fatal(err)
		}
		if _, err := ctx.MerkleData(tx); !errors.Is(err, ErrFormat) {
			t.Fatal(err)
		}
		if !errors.Is(ValidateStandalone(tx, 0, 1), ErrFormat) || !errors.Is(ValidateInBlock(tx, 0, 1), ErrFormat) {
			t.Fatal("invalid standalone or block transaction accepted")
		}
		if got, err := TotalFees([]Transaction{must(NewTransfer(0, 1, key, r, one)), tx}); got != zero || !errors.Is(err, ErrFormat) {
			t.Fatal("partial fees", got, err)
		}
	}
	if got, err := TotalFees(nil); got != zero || err != nil {
		t.Fatal("empty fees", got, err)
	}
}

func TestTimedTransactionBoundaries(t *testing.T) {
	for _, tx := range examples(identity.PublicKey{1}) {
		switch tx.TypeCode() {
		case TypeTransfer, TypeBatchTransfer, TypeGenesisWithdrawal:
			for _, tc := range []struct {
				now, height uint64
				err         error
			}{{123 - protocol.MaxFutureTimestamp, 1, nil}, {122 - protocol.MaxFutureTimestamp, 1, ErrTimestamp}, {123, 1234, nil}, {123, 1235, ErrValidity}, {123, 0, ErrValidity}} {
				if err := ValidateStandalone(tx, tc.now, tc.height); !errors.Is(err, tc.err) {
					t.Fatal(tx.TypeCode(), tc, err)
				}
			}
			if err := ValidateInBlock(tx, 122, 1); !errors.Is(err, ErrTimestamp) {
				t.Fatal(err)
			}
			if err := ValidateInBlock(tx, 123, 1235); !errors.Is(err, ErrValidity) {
				t.Fatal(err)
			}
			if err := ValidateInBlock(tx, 123, 1234); err != nil {
				t.Fatal(err)
			}
		default:
			if err := ValidateStandalone(tx, 123, 1); !errors.Is(err, ErrFormat) || ValidateInBlock(tx, 123, 1) != nil {
				t.Fatal(tx.TypeCode(), err)
			}
		}
	}
}

func TestDecodeRejectsInvalidPayments(t *testing.T) {
	for _, tx := range examples(identity.PublicKey{1}) {
		wire := must(Marshal(tx))
		switch tx.TypeCode() {
		case TypeTransfer, TypeBlockSubsidy, TypeGenesisWithdrawal, TypeGenesisIssuance:
			end := len(wire)
			if tx.TypeCode() == TypeTransfer {
				end -= identity.SignatureSize + monetary.AmountSize
			}
			clear(wire[end-monetary.AmountSize : end])
		case TypeBatchTransfer:
			first := PrefixSize + TimestampSize + ValidUntilHeightSize + identity.PublicKeySize + RecipientCountSize
			copy(wire[first+RecipientSize:first+2*RecipientSize], wire[first:first+RecipientSize])
		case TypeStakeDeposit:
			end := len(wire) - identity.SignatureSize - monetary.AmountSize
			clear(wire[end-monetary.AmountSize : end])
		default:
			continue
		}
		if decoded, n, err := DecodePrefix(wire); decoded != nil || n != 0 || !errors.Is(err, ErrPayment) {
			t.Fatal("decoded invalid payment", tx.TypeCode(), n, err)
		}
	}
}
