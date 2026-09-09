package e2ee

import "testing"

func TestValidSlotType(t *testing.T) {
	if !ValidSlotType(SlotTypePassword) {
		t.Fatal("password slot type should be valid")
	}
	if ValidSlotType("invalid") {
		t.Fatal("unknown slot type should be invalid")
	}
}

func TestValidateSlotWrapBlob(t *testing.T) {
	if err := ValidateSlotWrapBlob("abc.def"); err != nil {
		t.Fatalf("valid blob: %v", err)
	}
	if err := ValidateSlotWrapBlob(""); err == nil {
		t.Fatal("empty blob should fail")
	}
}
