package padding

import (
	"testing"
)

func TestDefaultPaddingFactoryValid(t *testing.T) {
	f := DefaultPaddingFactory.Load()
	if f == nil {
		t.Fatal("DefaultPaddingFactory is nil")
	}
	if f.Stop != 8 {
		t.Fatalf("expected Stop=8, got %d", f.Stop)
	}
	sizes := f.GenerateRecordPayloadSizes(0)
	if len(sizes) != 1 || sizes[0] != 30 {
		t.Fatalf("unexpected pkt 0 sizes: %v", sizes)
	}
	sizes2 := f.GenerateRecordPayloadSizes(2)
	if len(sizes2) != 9 {
		t.Fatalf("expected 9 entries for pkt 2 (5 ranges + 4 checkmarks), got %d: %v", len(sizes2), sizes2)
	}
}

func TestNewPaddingFactoryRejectsNegativeStop(t *testing.T) {
	raw := []byte("stop=-1\n0=30-30\n")
	if f := NewPaddingFactory(raw); f != nil {
		t.Fatalf("expected negative stop to be rejected, got Stop=%d", f.Stop)
	}
}

func TestNewPaddingFactoryRejectsExcessiveStop(t *testing.T) {
	raw := []byte("stop=100000\n0=30-30\n")
	if f := NewPaddingFactory(raw); f != nil {
		t.Fatalf("expected excessive stop to be rejected, got Stop=%d", f.Stop)
	}
}

func TestGenerateRecordPayloadSizesBounds(t *testing.T) {
	// Maliciously large padding sizes must not produce values > MaxPaddingRecordSize
	// which would cause OOM or uint16 header truncation.
	raw := []byte("stop=2\n0=999999999-999999999\n1=100000-200000\n")
	f := NewPaddingFactory(raw)
	if f == nil {
		// Rejecting the invalid scheme outright is also acceptable.
		return
	}
	for pkt := uint32(0); pkt < 2; pkt++ {
		for _, sz := range f.GenerateRecordPayloadSizes(pkt) {
			if sz == CheckMark {
				continue
			}
			if sz <= 0 || sz > 65535-7 {
				t.Fatalf("pkt %d generated out-of-bounds padding size: %d", pkt, sz)
			}
		}
	}
}
