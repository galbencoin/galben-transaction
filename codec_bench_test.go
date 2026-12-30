// Benchmarks of the encoder and the decoder.

package transaction

import (
	"fmt"
	"testing"

	"galben.org/node/internal/identity"
	"galben.org/node/internal/monetary"
)

func BenchmarkCodec(b *testing.B) {
	key := identity.PublicKey{1}
	rs := make([]Recipient, MaxRecipientsPerTransaction)
	for i := range rs {
		rs[i] = Recipient{identity.Address{byte(i + 1)}, minimumPayment}
	}
	txs := append(examples(key), must(NewBatchTransfer(1, 1, key, rs, monetary.Amount{15: 1})))
	for _, tx := range txs {
		wire := must(Marshal(tx))
		name := fmt.Sprintf("type=%d/size=%d", tx.TypeCode(), len(wire))
		b.Run("Marshal/"+name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				must(Marshal(tx))
			}
		})
		b.Run("Unmarshal/"+name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				must(Unmarshal(wire))
			}
		})
	}
}
