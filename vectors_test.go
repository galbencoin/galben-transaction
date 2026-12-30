// Fixed encodings that detect any change in the wire format.

package transaction

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"galben.org/node/internal/identity"
	"galben.org/node/internal/monetary"
)

// The expected values were calculated with an independent encoder, not with
// this package. They fix the consensus format of version one. Never regenerate
// them to make a failing test pass.
func TestWireVectors(t *testing.T) {
	// A distinct value per field makes every change of order visible.
	fill := func(dst []byte, v byte) { copy(dst, bytes.Repeat([]byte{v}, len(dst))) }
	var key identity.PublicKey
	var a, b Recipient
	var source [HashSize]byte
	var sig identity.Signature
	fill(key[:], 0x11)
	fill(a.RecipientAddress[:], 0x22)
	fill(b.RecipientAddress[:], 0x23)
	fill(source[:], 0x33)
	fill(sig[:], 0x88)
	a.Amount = monetary.Amount{14: 0x27, 15: 0x15} // 10,005 units
	b.Amount = monetary.Amount{14: 0x27, 15: 0x16} // 10,006 units
	stake, fee := monetary.Amount{15: 5}, monetary.Amount{15: 7}

	ctx := Context{ActivationTimestamp: 300}
	fill(ctx.ChainID[:], 0x55)
	fill(ctx.PreviousBlockHash[:], 0x66)
	fill(ctx.PublicKey[:], 0x77)

	issuance := must(NewGenesisIssuance())
	fill(issuance.GenesisSalt[:], 0x44)
	issuanceWire := "0581c3a94cea66ccae2246f9065cadb917831f2cced7676e6f390b883308b0a2"
	issuanceID := "5e66910e82d8b8f3c9ce9fecc95770eebcab42bbf0c33f548f636768553504aa7dc684ad5be0869dc9bc7d8c3e39567f"
	if monetary.GenesisTransactionCount == 1_000 {
		// Testnet divides the same issuance into smaller amounts.
		issuanceWire = "d21a9692727b118816f2ff5580049c1930ea511e3cc58c5d4da003ca433cb70d"
		issuanceID = "8b28b91b6ba645a4c71fab6239274ceadd9447436395ee51e475170e5fea6749e43166353c42eb8e0749041a89b47404"
	}

	for _, tc := range []struct {
		tx       Transaction
		size     int
		wire, id string // SHA-256 of the encoding and transaction identifier
	}{
		{must(NewTransfer(123, 1234, key, a, fee)), 7317,
			"79e12be80bbf4be46a623e1ba5212beee2bc70ff4c855ef148a417c8d9e359ae",
			"df2f37969f8b7393d67fbf2944fc584e2da5c13ca5f07b2dcba5685ab3172e5a88cc28d396f99c75f8d219764a03efa8"},
		{must(NewFeePayment(a)), 66,
			"d11016b9983543687b32c67fabe7217d6cb94a81c74fbe1088c1abe2db784e5e",
			"ffef9a903b470ae459f54dd7fd0fbf778b61f65f8f4ff9f18310a40eaf8fbd58db2fa48e934b08159e6d9efbedccd78d"},
		{must(NewBlockSubsidy(a)), 66,
			"89e16c5b3a955a5ebbc0e8976207d0a9153d19680ec6952b0b8a5814364ed7b3",
			"9f772d3c539a17f9a1f5f898d302ae9abe19729b3dd75487e963f3df45132a5999092f3ff1dc42816f5f76bd8edbc5a2"},
		{must(NewStakeDeposit(key, stake, fee)), 7253,
			"feba176d9e4fd391d9d6915f9f0ec9cd640106c0ff10f63251bc8bf7728e9e7e",
			"9dd59bf09863baa8dd1f3e236f0fc02efe79941e51f18516a0262079804ac2ea3cc0e48af8d4823febf974477e933f06"},
		{issuance, 34, issuanceWire, issuanceID},
		{must(NewGenesisWithdrawal(123, 1234, source, a)), 130,
			"07da75cab6a20d7aa4fc71443bedd53323ebb323a6f0440a04b4161923dbaa63",
			"0887986c3456b0f31a78c81d0440ad05ca91d4a51e4f49555dd50022cbe360e3e4b89f72dfe84038da535a893e8c93d5"},
		{must(NewBatchTransfer(123, 1234, key, []Recipient{a, b}, fee)), 7383,
			"ada4f0bb5cfdbeee3a423c814407513071832747021815b550dd890be6d0ab3b",
			"04dfb8dde3d57c316032a3475258f4f5e5882fbcd2bdc7e4b54f3b0db1eb8efa6becf9e2c7704b75077b619e319d3799"},
	} {
		if s := signature(tc.tx); s != nil {
			*s = sig
		}
		wire := must(Marshal(tc.tx))
		if len(wire) != tc.size {
			t.Error("size", tc.tx.TypeCode(), len(wire))
		}
		if sum := sha256.Sum256(wire); hex.EncodeToString(sum[:]) != tc.wire {
			t.Errorf("type %d: encoding changed: %x", tc.tx.TypeCode(), sum)
		}
		if id := must(ctx.Hash(tc.tx)); hex.EncodeToString(id[:]) != tc.id {
			t.Errorf("type %d: identifier changed: %x", tc.tx.TypeCode(), id)
		}
	}
}
