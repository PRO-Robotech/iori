// Command protocontract builds the Iori descriptor set with its pinned dependencies.
package main

import (
	"archive/zip"
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"

	_ "github.com/PRO-Robotech/corelib/api/corelib/api/v1"
	_ "github.com/PRO-Robotech/corelib/api/corelib/authz/v1"
	_ "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/bufbuild/protocompile"
	"github.com/bufbuild/protocompile/linker"
	_ "google.golang.org/genproto/googleapis/rpc/errdetails"
	_ "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
)

const registrationProto = "kaname/cloud/iam/v1/internal_iam_service.proto"

func main() {
	if len(os.Args) != 5 && len(os.Args) != 6 {
		fmt.Fprintln(os.Stderr, "Usage: protocontract IORI_PROTO_DIR KANAME_ZIP KANAME_PROTO_ROOT OUTPUT_DESCRIPTOR_SET [KANAME_REGISTRATION_DESCRIPTOR_SET]")
		os.Exit(2)
	}
	if err := build(os.Args[1], os.Args[2], os.Args[3], os.Args[4:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func build(ioriDir, kanameZip, kanameProtoRoot string, outputs []string) error {
	if len(outputs) == 2 && outputs[0] == outputs[1] {
		return fmt.Errorf("the Iori and Kaname registration descriptors need distinct output files")
	}
	archive, err := zip.OpenReader(kanameZip)
	if err != nil {
		return fmt.Errorf("open Kaname module archive: %w", err)
	}
	defer archive.Close()
	kanameFiles, err := fs.Sub(&archive.Reader, kanameProtoRoot)
	if err != nil {
		return fmt.Errorf("locate Kaname proto files: %w", err)
	}
	iori := &protocompile.SourceResolver{ImportPaths: []string{ioriDir}}
	kaname := &protocompile.SourceResolver{Accessor: func(path string) (io.ReadCloser, error) {
		return kanameFiles.Open(path)
	}}
	resolver := protocompile.ResolverFunc(func(path string) (protocompile.SearchResult, error) {
		switch {
		case strings.HasPrefix(path, "kacho/cloud/iori/"):
			return iori.FindFileByPath(path)
		case strings.HasPrefix(path, "kaname/"):
			return kaname.FindFileByPath(path)
		default:
			file, err := protoregistry.GlobalFiles.FindFileByPath(path)
			return protocompile.SearchResult{Desc: file}, err
		}
	})
	compiler := protocompile.Compiler{Resolver: protocompile.WithStandardImports(resolver)}
	files, err := compiler.Compile(context.Background(),
		"kacho/cloud/iori/v1/iori_service.proto",
		"kaname/cloud/iam/v1/access_binding_service.proto",
		"kaname/cloud/iam/v1/authorize_service.proto",
		"kaname/cloud/iam/v1/catalog_publication_service.proto",
		registrationProto,
		"kaname/cloud/iam/v1/membership_service.proto",
		"kaname/cloud/iam/v1/project_service.proto",
		"corelib/operation/operation_service.proto",
		// Dynamic clients need the types carried in grpc-status-details-bin.
		"google/rpc/error_details.proto",
		"google/rpc/status.proto",
	)
	if err != nil {
		return fmt.Errorf("compile protobuf contracts: %w", err)
	}
	if err := writeDescriptorSet(outputs[0], files); err != nil {
		return err
	}
	if len(outputs) == 2 {
		return writeDescriptorSet(outputs[1], linker.Files{files.FindFileByPath(registrationProto)})
	}
	return nil
}

func writeDescriptorSet(output string, files linker.Files) error {
	set := &descriptorpb.FileDescriptorSet{}
	seen := make(map[string]bool)
	var addFile func(protoreflect.FileDescriptor)
	addFile = func(file protoreflect.FileDescriptor) {
		if seen[file.Path()] {
			return
		}
		seen[file.Path()] = true
		for i := 0; i < file.Imports().Len(); i++ {
			addFile(file.Imports().Get(i).FileDescriptor)
		}
		set.File = append(set.File, protodesc.ToFileDescriptorProto(file))
	}
	for _, file := range files {
		addFile(file)
	}
	data, err := (proto.MarshalOptions{Deterministic: true}).Marshal(set)
	if err != nil {
		return fmt.Errorf("encode protobuf descriptor set: %w", err)
	}
	return os.WriteFile(output, data, 0644)
}
