package clickhouse

import (
	"bytes"
	"reflect"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/timestamppb"

	auditv1 "github.com/dynasmon/Seagull-contracts/gen/go/seagull/audit/v1"
)

// A field of the contract the store does not keep is a checkpoint that no
// longer verifies once it is read back, since its signature covers every field.
func TestACheckpointIsKeptFieldByFieldInTheColumnsTheSchemaCreates(t *testing.T) {
	if err := auditCheckpointsAgreeWithSchema(); err != nil {
		t.Fatalf("the checkpoint adapter and the embedded schema disagree: %v", err)
	}

	fields := (&auditv1.Checkpoint{}).ProtoReflect().Descriptor().Fields()
	named := make([]string, 0, fields.Len())
	for index := range fields.Len() {
		named = append(named, string(fields.Get(index).Name()))
	}
	if !slices.Equal(named, auditCheckpointColumns) {
		t.Fatalf("a checkpoint carries %v and %s keeps %v", named, auditCheckpointsTable, auditCheckpointColumns)
	}

	checkpoint := &auditv1.Checkpoint{
		Chain:         "tenant-a",
		Sequence:      7,
		Digest:        bytes.Repeat([]byte{1}, 32),
		PrunedThrough: 3,
		SignedAt:      timestamppb.New(time.Unix(1_800_000_000, 123_456_789)),
		Previous:      bytes.Repeat([]byte{2}, 32),
		KeyId:         bytes.Repeat([]byte{3}, 32),
		Signature:     bytes.Repeat([]byte{4}, 64),
	}
	values := auditCheckpointValues(checkpoint)
	for index := range fields.Len() {
		held := checkpoint.ProtoReflect().Get(fields.Get(index)).Interface()
		if message, ok := held.(protoreflect.Message); ok {
			held = message.Interface().(*timestamppb.Timestamp).AsTime()
		}
		if !reflect.DeepEqual(values[index], held) {
			t.Errorf("%s is written as %v, and the checkpoint holds %v", named[index], values[index], held)
		}
	}
}
