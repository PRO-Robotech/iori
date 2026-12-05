// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apigrpc

import (
	"errors"
	"io"

	"google.golang.org/grpc/encoding"
	grpcproto "google.golang.org/grpc/encoding/proto"
	"google.golang.org/grpc/mem"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	// The status validators allow 32 components with 50 ready instances and
	// 100 destinations each, 32 diagnostics, and 100 revisions per retirement.
	// Headroom lets ordinary shape violations use the service's field errors.
	maxStatusMessages = 2 * (32*(1+50+100) + 32 + store.MaxRouteRetirements + statusevidence.MaxWorkloadRetirementObservations)
	maxStatusScalars  = 2 * (store.MaxRouteRetirements * 100)
	maxBarrierProofs  = 2 * store.MaxFenceTargets
	maxUnknownBytes   = 4 << 10
)

var (
	errReportShape = errors.New("report exceeds the protobuf decode budget")
	errReportWire  = errors.New("invalid protobuf field number")
)

type reportCodec struct{ encoding.CodecV2 }

func newReportCodec() encoding.CodecV2 {
	return reportCodec{CodecV2: encoding.GetCodecV2(grpcproto.Name)}
}

func (c reportCodec) Unmarshal(data mem.BufferSlice, v any) error {
	budget := reportDecodeBudget{unknownBytes: maxUnknownBytes}
	switch v.(type) {
	case *ioriv1.ReportStatusRequest:
		budget.messages, budget.scalars = maxStatusMessages, maxStatusScalars
	case *ioriv1.ReportAssignmentBarrierRequest:
		budget.messages = maxBarrierProofs
	default:
		return c.CodecV2.Unmarshal(data, v)
	}
	message := v.(proto.Message)
	reflection := message.ProtoReflect()
	if !reflection.IsValid() {
		return c.CodecV2.Unmarshal(data, v)
	}
	buf := data.MaterializeToBuffer(mem.DefaultBufferPool())
	defer buf.Free()
	switch err := budget.scan(buf.ReadOnlyData(), reflection.Descriptor()); err {
	case nil:
		return c.CodecV2.Unmarshal(mem.BufferSlice{buf}, v)
	case errReportShape:
		// gRPC wraps codec errors as INTERNAL before interceptors run. Use one
		// unknown field to let admission reject the request after authentication.
		proto.Reset(message)
		reflection.SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 3, protowire.VarintType), 0))
		return nil
	default:
		return err
	}
}

type reportDecodeBudget struct {
	messages     int
	scalars      int
	unknownBytes int
}

// Scan uses the generated schema and a single budget across every nested
// occurrence. Singular messages may merge on the wire. Only repeated entries
// grow the decoded object graph when the same field is encountered again.
func (b *reportDecodeBudget) scan(data []byte, schema protoreflect.MessageDescriptor) error {
	fields := schema.Fields()
	for len(data) != 0 {
		number, wire, tagSize := protowire.ConsumeTag(data)
		if tagSize < 0 {
			return protowire.ParseError(tagSize)
		}
		if number > protowire.MaxValidNumber {
			return errReportWire
		}
		data = data[tagSize:]
		field := fields.ByNumber(number)
		expected := protowire.Type(-1)
		if field != nil {
			expected = reportWireType(field.Kind())
		}
		packed := field != nil && field.IsList() && wire == protowire.BytesType && expected != wire
		if !packed && wire != expected {
			size, err := b.unknownField(number, wire, tagSize, data)
			if err != nil {
				return err
			}
			data = data[size:]
			continue
		}
		if wire == protowire.BytesType && (packed || field.Message() != nil) {
			body, size := protowire.ConsumeBytes(data)
			if size < 0 {
				return protowire.ParseError(size)
			}
			if packed {
				if err := b.packed(body, expected); err != nil {
					return err
				}
			} else {
				if field.IsList() {
					b.messages--
					if b.messages < 0 {
						return errReportShape
					}
				}
				if err := b.scan(body, field.Message()); err != nil {
					return err
				}
			}
			data = data[size:]
			continue
		}
		size := protowire.ConsumeFieldValue(number, wire, data)
		if size < 0 {
			return protowire.ParseError(size)
		}
		if field.IsList() {
			b.scalars--
			if b.scalars < 0 {
				return errReportShape
			}
		}
		data = data[size:]
	}
	return nil
}

func (b *reportDecodeBudget) packed(data []byte, wire protowire.Type) error {
	for len(data) != 0 {
		size := protowire.ConsumeFieldValue(0, wire, data)
		if size < 0 {
			return protowire.ParseError(size)
		}
		b.scalars--
		if b.scalars < 0 {
			return errReportShape
		}
		data = data[size:]
	}
	return nil
}

func (b *reportDecodeBudget) unknownField(number protowire.Number, wire protowire.Type, tagSize int, data []byte) (int, error) {
	// A group is the only wire type whose extent takes recursive parsing.
	// Even that work fits the remaining unknown-field allowance.
	available := len(data)
	if wire == protowire.StartGroupType {
		available = min(available, max(0, b.unknownBytes-tagSize))
	}
	size := protowire.ConsumeFieldValue(number, wire, data[:available])
	if size < 0 {
		err := protowire.ParseError(size)
		if available < len(data) && err == io.ErrUnexpectedEOF {
			return 0, errReportShape
		}
		return 0, err
	}
	b.unknownBytes -= tagSize + size
	if b.unknownBytes < 0 {
		return 0, errReportShape
	}
	return size, nil
}

func reportWireType(kind protoreflect.Kind) protowire.Type {
	switch kind {
	case protoreflect.MessageKind, protoreflect.StringKind, protoreflect.BytesKind:
		return protowire.BytesType
	case protoreflect.DoubleKind, protoreflect.Fixed64Kind, protoreflect.Sfixed64Kind:
		return protowire.Fixed64Type
	case protoreflect.FloatKind, protoreflect.Fixed32Kind, protoreflect.Sfixed32Kind:
		return protowire.Fixed32Type
	default:
		return protowire.VarintType
	}
}
