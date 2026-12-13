package juannovas_sdk_go

// #include <juannovas_sdk_go.h>
import "C"

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"runtime"
	"sync/atomic"
	"unsafe"
)

// This is needed, because as of go 1.24
// type RustBuffer C.RustBuffer cannot have methods,
// RustBuffer is treated as non-local type
type GoRustBuffer struct {
	inner C.RustBuffer
}

type RustBufferI interface {
	AsReader() *bytes.Reader
	Free()
	ToGoBytes() []byte
	Data() unsafe.Pointer
	Len() uint64
	Capacity() uint64
}

// C.RustBuffer fields exposed as an interface so they can be accessed in different Go packages.
// See https://github.com/golang/go/issues/13467
type ExternalCRustBuffer interface {
	Data() unsafe.Pointer
	Len() uint64
	Capacity() uint64
}

func RustBufferFromC(b C.RustBuffer) ExternalCRustBuffer {
	return GoRustBuffer{
		inner: b,
	}
}

func CFromRustBuffer(b ExternalCRustBuffer) C.RustBuffer {
	return C.RustBuffer{
		capacity: C.uint64_t(b.Capacity()),
		len:      C.uint64_t(b.Len()),
		data:     (*C.uchar)(b.Data()),
	}
}

func RustBufferFromExternal(b ExternalCRustBuffer) GoRustBuffer {
	return GoRustBuffer{
		inner: C.RustBuffer{
			capacity: C.uint64_t(b.Capacity()),
			len:      C.uint64_t(b.Len()),
			data:     (*C.uchar)(b.Data()),
		},
	}
}

func (cb GoRustBuffer) Capacity() uint64 {
	return uint64(cb.inner.capacity)
}

func (cb GoRustBuffer) Len() uint64 {
	return uint64(cb.inner.len)
}

func (cb GoRustBuffer) Data() unsafe.Pointer {
	return unsafe.Pointer(cb.inner.data)
}

func (cb GoRustBuffer) AsReader() *bytes.Reader {
	b := unsafe.Slice((*byte)(cb.inner.data), C.uint64_t(cb.inner.len))
	return bytes.NewReader(b)
}

func (cb GoRustBuffer) Free() {
	rustCall(func(status *C.RustCallStatus) bool {
		C.ffi_juannovas_sdk_go_rustbuffer_free(cb.inner, status)
		return false
	})
}

func (cb GoRustBuffer) ToGoBytes() []byte {
	return C.GoBytes(unsafe.Pointer(cb.inner.data), C.int(cb.inner.len))
}

func stringToRustBuffer(str string) C.RustBuffer {
	return bytesToRustBuffer([]byte(str))
}

func bytesToRustBuffer(b []byte) C.RustBuffer {
	if len(b) == 0 {
		return C.RustBuffer{}
	}
	// We can pass the pointer along here, as it is pinned
	// for the duration of this call
	foreign := C.ForeignBytes{
		len:  C.int(len(b)),
		data: (*C.uchar)(unsafe.Pointer(&b[0])),
	}

	return rustCall(func(status *C.RustCallStatus) C.RustBuffer {
		return C.ffi_juannovas_sdk_go_rustbuffer_from_bytes(foreign, status)
	})
}

type BufLifter[GoType any] interface {
	Lift(value RustBufferI) GoType
}

type BufLowerer[GoType any] interface {
	Lower(value GoType) C.RustBuffer
}

type BufReader[GoType any] interface {
	Read(reader io.Reader) GoType
}

type BufWriter[GoType any] interface {
	Write(writer io.Writer, value GoType)
}

func LowerIntoRustBuffer[GoType any](bufWriter BufWriter[GoType], value GoType) C.RustBuffer {
	// This might be not the most efficient way but it does not require knowing allocation size
	// beforehand
	var buffer bytes.Buffer
	bufWriter.Write(&buffer, value)

	bytes, err := io.ReadAll(&buffer)
	if err != nil {
		panic(fmt.Errorf("reading written data: %w", err))
	}
	return bytesToRustBuffer(bytes)
}

func LiftFromRustBuffer[GoType any](bufReader BufReader[GoType], rbuf RustBufferI) GoType {
	defer rbuf.Free()
	reader := rbuf.AsReader()
	item := bufReader.Read(reader)
	if reader.Len() > 0 {
		// TODO: Remove this
		leftover, _ := io.ReadAll(reader)
		panic(fmt.Errorf("Junk remaining in buffer after lifting: %s", string(leftover)))
	}
	return item
}

func rustCallWithError[E any, U any](converter BufReader[E], callback func(*C.RustCallStatus) U) (U, E) {
	var status C.RustCallStatus
	returnValue := callback(&status)
	err := checkCallStatus(converter, status)
	return returnValue, err
}

func checkCallStatus[E any](converter BufReader[E], status C.RustCallStatus) E {
	switch status.code {
	case 0:
		var zero E
		return zero
	case 1:
		return LiftFromRustBuffer(converter, GoRustBuffer{inner: status.errorBuf})
	case 2:
		// when the rust code sees a panic, it tries to construct a rustBuffer
		// with the message.  but if that code panics, then it just sends back
		// an empty buffer.
		if status.errorBuf.len > 0 {
			panic(fmt.Errorf("%s", FfiConverterStringINSTANCE.Lift(GoRustBuffer{inner: status.errorBuf})))
		} else {
			panic(fmt.Errorf("Rust panicked while handling Rust panic"))
		}
	default:
		panic(fmt.Errorf("unknown status code: %d", status.code))
	}
}

func checkCallStatusUnknown(status C.RustCallStatus) error {
	switch status.code {
	case 0:
		return nil
	case 1:
		panic(fmt.Errorf("function not returning an error returned an error"))
	case 2:
		// when the rust code sees a panic, it tries to construct a C.RustBuffer
		// with the message.  but if that code panics, then it just sends back
		// an empty buffer.
		if status.errorBuf.len > 0 {
			panic(fmt.Errorf("%s", FfiConverterStringINSTANCE.Lift(GoRustBuffer{
				inner: status.errorBuf,
			})))
		} else {
			panic(fmt.Errorf("Rust panicked while handling Rust panic"))
		}
	default:
		return fmt.Errorf("unknown status code: %d", status.code)
	}
}

func rustCall[U any](callback func(*C.RustCallStatus) U) U {
	returnValue, err := rustCallWithError[error](nil, callback)
	if err != nil {
		panic(err)
	}
	return returnValue
}

type NativeError interface {
	AsError() error
}

func writeInt8(writer io.Writer, value int8) {
	if err := binary.Write(writer, binary.BigEndian, value); err != nil {
		panic(err)
	}
}

func writeUint8(writer io.Writer, value uint8) {
	if err := binary.Write(writer, binary.BigEndian, value); err != nil {
		panic(err)
	}
}

func writeInt16(writer io.Writer, value int16) {
	if err := binary.Write(writer, binary.BigEndian, value); err != nil {
		panic(err)
	}
}

func writeUint16(writer io.Writer, value uint16) {
	if err := binary.Write(writer, binary.BigEndian, value); err != nil {
		panic(err)
	}
}

func writeInt32(writer io.Writer, value int32) {
	if err := binary.Write(writer, binary.BigEndian, value); err != nil {
		panic(err)
	}
}

func writeUint32(writer io.Writer, value uint32) {
	if err := binary.Write(writer, binary.BigEndian, value); err != nil {
		panic(err)
	}
}

func writeInt64(writer io.Writer, value int64) {
	if err := binary.Write(writer, binary.BigEndian, value); err != nil {
		panic(err)
	}
}

func writeUint64(writer io.Writer, value uint64) {
	if err := binary.Write(writer, binary.BigEndian, value); err != nil {
		panic(err)
	}
}

func writeFloat32(writer io.Writer, value float32) {
	if err := binary.Write(writer, binary.BigEndian, value); err != nil {
		panic(err)
	}
}

func writeFloat64(writer io.Writer, value float64) {
	if err := binary.Write(writer, binary.BigEndian, value); err != nil {
		panic(err)
	}
}

func readInt8(reader io.Reader) int8 {
	var result int8
	if err := binary.Read(reader, binary.BigEndian, &result); err != nil {
		panic(err)
	}
	return result
}

func readUint8(reader io.Reader) uint8 {
	var result uint8
	if err := binary.Read(reader, binary.BigEndian, &result); err != nil {
		panic(err)
	}
	return result
}

func readInt16(reader io.Reader) int16 {
	var result int16
	if err := binary.Read(reader, binary.BigEndian, &result); err != nil {
		panic(err)
	}
	return result
}

func readUint16(reader io.Reader) uint16 {
	var result uint16
	if err := binary.Read(reader, binary.BigEndian, &result); err != nil {
		panic(err)
	}
	return result
}

func readInt32(reader io.Reader) int32 {
	var result int32
	if err := binary.Read(reader, binary.BigEndian, &result); err != nil {
		panic(err)
	}
	return result
}

func readUint32(reader io.Reader) uint32 {
	var result uint32
	if err := binary.Read(reader, binary.BigEndian, &result); err != nil {
		panic(err)
	}
	return result
}

func readInt64(reader io.Reader) int64 {
	var result int64
	if err := binary.Read(reader, binary.BigEndian, &result); err != nil {
		panic(err)
	}
	return result
}

func readUint64(reader io.Reader) uint64 {
	var result uint64
	if err := binary.Read(reader, binary.BigEndian, &result); err != nil {
		panic(err)
	}
	return result
}

func readFloat32(reader io.Reader) float32 {
	var result float32
	if err := binary.Read(reader, binary.BigEndian, &result); err != nil {
		panic(err)
	}
	return result
}

func readFloat64(reader io.Reader) float64 {
	var result float64
	if err := binary.Read(reader, binary.BigEndian, &result); err != nil {
		panic(err)
	}
	return result
}

func init() {

	uniffiCheckChecksums()
}

func uniffiCheckChecksums() {
	// Get the bindings contract version from our ComponentInterface
	bindingsContractVersion := 30
	// Get the scaffolding contract version by calling the into the dylib
	scaffoldingContractVersion := rustCall(func(_uniffiStatus *C.RustCallStatus) C.uint32_t {
		return C.ffi_juannovas_sdk_go_uniffi_contract_version()
	})
	if bindingsContractVersion != int(scaffoldingContractVersion) {
		// If this happens try cleaning and rebuilding your project
		panic("juannovas_sdk_go: UniFFI contract version mismatch")
	}
	{
		checksum := rustCall(func(_uniffiStatus *C.RustCallStatus) C.uint16_t {
			return C.uniffi_juannovas_sdk_go_checksum_method_authenticator_validate_cognito_token()
		})
		if checksum != 52487 {
			// If this happens try cleaning and rebuilding your project
			panic("juannovas_sdk_go: uniffi_juannovas_sdk_go_checksum_method_authenticator_validate_cognito_token: UniFFI API checksum mismatch")
		}
	}
	{
		checksum := rustCall(func(_uniffiStatus *C.RustCallStatus) C.uint16_t {
			return C.uniffi_juannovas_sdk_go_checksum_method_authenticator_validate_internal_token()
		})
		if checksum != 5832 {
			// If this happens try cleaning and rebuilding your project
			panic("juannovas_sdk_go: uniffi_juannovas_sdk_go_checksum_method_authenticator_validate_internal_token: UniFFI API checksum mismatch")
		}
	}
	{
		checksum := rustCall(func(_uniffiStatus *C.RustCallStatus) C.uint16_t {
			return C.uniffi_juannovas_sdk_go_checksum_method_notifier_send()
		})
		if checksum != 48094 {
			// If this happens try cleaning and rebuilding your project
			panic("juannovas_sdk_go: uniffi_juannovas_sdk_go_checksum_method_notifier_send: UniFFI API checksum mismatch")
		}
	}
	{
		checksum := rustCall(func(_uniffiStatus *C.RustCallStatus) C.uint16_t {
			return C.uniffi_juannovas_sdk_go_checksum_constructor_authenticator_new()
		})
		if checksum != 35703 {
			// If this happens try cleaning and rebuilding your project
			panic("juannovas_sdk_go: uniffi_juannovas_sdk_go_checksum_constructor_authenticator_new: UniFFI API checksum mismatch")
		}
	}
	{
		checksum := rustCall(func(_uniffiStatus *C.RustCallStatus) C.uint16_t {
			return C.uniffi_juannovas_sdk_go_checksum_constructor_notifier_new()
		})
		if checksum != 48737 {
			// If this happens try cleaning and rebuilding your project
			panic("juannovas_sdk_go: uniffi_juannovas_sdk_go_checksum_constructor_notifier_new: UniFFI API checksum mismatch")
		}
	}
}

type FfiConverterUint64 struct{}

var FfiConverterUint64INSTANCE = FfiConverterUint64{}

func (FfiConverterUint64) Lower(value uint64) C.uint64_t {
	return C.uint64_t(value)
}

func (FfiConverterUint64) Write(writer io.Writer, value uint64) {
	writeUint64(writer, value)
}

func (FfiConverterUint64) Lift(value C.uint64_t) uint64 {
	return uint64(value)
}

func (FfiConverterUint64) Read(reader io.Reader) uint64 {
	return readUint64(reader)
}

type FfiDestroyerUint64 struct{}

func (FfiDestroyerUint64) Destroy(_ uint64) {}

type FfiConverterBool struct{}

var FfiConverterBoolINSTANCE = FfiConverterBool{}

func (FfiConverterBool) Lower(value bool) C.int8_t {
	if value {
		return C.int8_t(1)
	}
	return C.int8_t(0)
}

func (FfiConverterBool) Write(writer io.Writer, value bool) {
	if value {
		writeInt8(writer, 1)
	} else {
		writeInt8(writer, 0)
	}
}

func (FfiConverterBool) Lift(value C.int8_t) bool {
	return value != 0
}

func (FfiConverterBool) Read(reader io.Reader) bool {
	return readInt8(reader) != 0
}

type FfiDestroyerBool struct{}

func (FfiDestroyerBool) Destroy(_ bool) {}

type FfiConverterString struct{}

var FfiConverterStringINSTANCE = FfiConverterString{}

func (FfiConverterString) Lift(rb RustBufferI) string {
	defer rb.Free()
	reader := rb.AsReader()
	b, err := io.ReadAll(reader)
	if err != nil {
		panic(fmt.Errorf("reading reader: %w", err))
	}
	return string(b)
}

func (FfiConverterString) Read(reader io.Reader) string {
	length := readInt32(reader)
	buffer := make([]byte, length)
	read_length, err := reader.Read(buffer)
	if err != nil && err != io.EOF {
		panic(err)
	}
	if read_length != int(length) {
		panic(fmt.Errorf("bad read length when reading string, expected %d, read %d", length, read_length))
	}
	return string(buffer)
}

func (FfiConverterString) Lower(value string) C.RustBuffer {
	return stringToRustBuffer(value)
}

func (c FfiConverterString) LowerExternal(value string) ExternalCRustBuffer {
	return RustBufferFromC(stringToRustBuffer(value))
}

func (FfiConverterString) Write(writer io.Writer, value string) {
	if len(value) > math.MaxInt32 {
		panic("String is too large to fit into Int32")
	}

	writeInt32(writer, int32(len(value)))
	write_length, err := io.WriteString(writer, value)
	if err != nil {
		panic(err)
	}
	if write_length != len(value) {
		panic(fmt.Errorf("bad write length when writing string, expected %d, written %d", len(value), write_length))
	}
}

type FfiDestroyerString struct{}

func (FfiDestroyerString) Destroy(_ string) {}

// Below is an implementation of synchronization requirements outlined in the link.
// https://github.com/mozilla/uniffi-rs/blob/0dc031132d9493ca812c3af6e7dd60ad2ea95bf0/uniffi_bindgen/src/bindings/kotlin/templates/ObjectRuntime.kt#L31

type FfiObject struct {
	handle        C.uint64_t
	callCounter   atomic.Int64
	cloneFunction func(C.uint64_t, *C.RustCallStatus) C.uint64_t
	freeFunction  func(C.uint64_t, *C.RustCallStatus)
	destroyed     atomic.Bool
}

func newFfiObject(
	handle C.uint64_t,
	cloneFunction func(C.uint64_t, *C.RustCallStatus) C.uint64_t,
	freeFunction func(C.uint64_t, *C.RustCallStatus),
) FfiObject {
	return FfiObject{
		handle:        handle,
		cloneFunction: cloneFunction,
		freeFunction:  freeFunction,
	}
}

func (ffiObject *FfiObject) incrementPointer(debugName string) C.uint64_t {
	for {
		counter := ffiObject.callCounter.Load()
		if counter <= -1 {
			panic(fmt.Errorf("%v object has already been destroyed", debugName))
		}
		if counter == math.MaxInt64 {
			panic(fmt.Errorf("%v object call counter would overflow", debugName))
		}
		if ffiObject.callCounter.CompareAndSwap(counter, counter+1) {
			break
		}
	}

	return rustCall(func(status *C.RustCallStatus) C.uint64_t {
		return ffiObject.cloneFunction(ffiObject.handle, status)
	})
}

func (ffiObject *FfiObject) decrementPointer() {
	if ffiObject.callCounter.Add(-1) == -1 {
		ffiObject.freeRustArcPtr()
	}
}

func (ffiObject *FfiObject) destroy() {
	if ffiObject.destroyed.CompareAndSwap(false, true) {
		if ffiObject.callCounter.Add(-1) == -1 {
			ffiObject.freeRustArcPtr()
		}
	}
}

func (ffiObject *FfiObject) freeRustArcPtr() {
	if ffiObject.handle == 0 {
		return
	}
	rustCall(func(status *C.RustCallStatus) int32 {
		ffiObject.freeFunction(ffiObject.handle, status)
		return 0
	})
}

type AuthenticatorInterface interface {
	ValidateCognitoToken(token string) (CognitoClaims, error)
	ValidateInternalToken(token string) bool
}
type Authenticator struct {
	ffiObject FfiObject
}

func NewAuthenticator(internalToken string, cognitoIssuer string, cognitoClientId string) *Authenticator {
	return FfiConverterAuthenticatorINSTANCE.Lift(rustCall(func(_uniffiStatus *C.RustCallStatus) C.uint64_t {
		return C.uniffi_juannovas_sdk_go_fn_constructor_authenticator_new(FfiConverterStringINSTANCE.Lower(internalToken), FfiConverterStringINSTANCE.Lower(cognitoIssuer), FfiConverterStringINSTANCE.Lower(cognitoClientId), _uniffiStatus)
	}))
}

func (_self *Authenticator) ValidateCognitoToken(token string) (CognitoClaims, error) {
	_pointer := _self.ffiObject.incrementPointer("*Authenticator")
	defer _self.ffiObject.decrementPointer()
	_uniffiRV, _uniffiErr := rustCallWithError[*CognitoError](FfiConverterCognitoError{}, func(_uniffiStatus *C.RustCallStatus) RustBufferI {
		return GoRustBuffer{
			inner: C.uniffi_juannovas_sdk_go_fn_method_authenticator_validate_cognito_token(
				_pointer, FfiConverterStringINSTANCE.Lower(token), _uniffiStatus),
		}
	})
	if _uniffiErr != nil {
		var _uniffiDefaultValue CognitoClaims
		return _uniffiDefaultValue, _uniffiErr
	} else {
		return FfiConverterCognitoClaimsINSTANCE.Lift(_uniffiRV), nil
	}
}

func (_self *Authenticator) ValidateInternalToken(token string) bool {
	_pointer := _self.ffiObject.incrementPointer("*Authenticator")
	defer _self.ffiObject.decrementPointer()
	return FfiConverterBoolINSTANCE.Lift(rustCall(func(_uniffiStatus *C.RustCallStatus) C.int8_t {
		return C.uniffi_juannovas_sdk_go_fn_method_authenticator_validate_internal_token(
			_pointer, FfiConverterStringINSTANCE.Lower(token), _uniffiStatus)
	}))
}
func (object *Authenticator) Destroy() {
	runtime.SetFinalizer(object, nil)
	object.ffiObject.destroy()
}

type FfiConverterAuthenticator struct{}

var FfiConverterAuthenticatorINSTANCE = FfiConverterAuthenticator{}

func (c FfiConverterAuthenticator) Lift(handle C.uint64_t) *Authenticator {
	result := &Authenticator{
		newFfiObject(
			handle,
			func(handle C.uint64_t, status *C.RustCallStatus) C.uint64_t {
				return C.uniffi_juannovas_sdk_go_fn_clone_authenticator(handle, status)
			},
			func(handle C.uint64_t, status *C.RustCallStatus) {
				C.uniffi_juannovas_sdk_go_fn_free_authenticator(handle, status)
			},
		),
	}
	runtime.SetFinalizer(result, (*Authenticator).Destroy)
	return result
}

func (c FfiConverterAuthenticator) Read(reader io.Reader) *Authenticator {
	return c.Lift(C.uint64_t(readUint64(reader)))
}

func (c FfiConverterAuthenticator) Lower(value *Authenticator) C.uint64_t {
	// TODO: this is bad - all synchronization from ObjectRuntime.go is discarded here,
	// because the handle will be decremented immediately after this function returns,
	// and someone will be left holding onto a non-locked handle.
	handle := value.ffiObject.incrementPointer("*Authenticator")
	defer value.ffiObject.decrementPointer()
	return handle
}

func (c FfiConverterAuthenticator) Write(writer io.Writer, value *Authenticator) {
	writeUint64(writer, uint64(c.Lower(value)))
}

func LiftFromExternalAuthenticator(handle uint64) *Authenticator {
	return FfiConverterAuthenticatorINSTANCE.Lift(C.uint64_t(handle))
}

func LowerToExternalAuthenticator(value *Authenticator) uint64 {
	return uint64(FfiConverterAuthenticatorINSTANCE.Lower(value))
}

type FfiDestroyerAuthenticator struct{}

func (_ FfiDestroyerAuthenticator) Destroy(value *Authenticator) {
	value.Destroy()
}

type NotifierInterface interface {
	Send(title string, message string, priority NotificationPriority) error
}
type Notifier struct {
	ffiObject FfiObject
}

func NewNotifier(ntfyUrl string, token string, topic *string) *Notifier {
	return FfiConverterNotifierINSTANCE.Lift(rustCall(func(_uniffiStatus *C.RustCallStatus) C.uint64_t {
		return C.uniffi_juannovas_sdk_go_fn_constructor_notifier_new(FfiConverterStringINSTANCE.Lower(ntfyUrl), FfiConverterStringINSTANCE.Lower(token), FfiConverterOptionalStringINSTANCE.Lower(topic), _uniffiStatus)
	}))
}

func (_self *Notifier) Send(title string, message string, priority NotificationPriority) error {
	_pointer := _self.ffiObject.incrementPointer("*Notifier")
	defer _self.ffiObject.decrementPointer()
	_, _uniffiErr := rustCallWithError[*NotificationError](FfiConverterNotificationError{}, func(_uniffiStatus *C.RustCallStatus) bool {
		C.uniffi_juannovas_sdk_go_fn_method_notifier_send(
			_pointer, FfiConverterStringINSTANCE.Lower(title), FfiConverterStringINSTANCE.Lower(message), FfiConverterNotificationPriorityINSTANCE.Lower(priority), _uniffiStatus)
		return false
	})
	return _uniffiErr.AsError()
}
func (object *Notifier) Destroy() {
	runtime.SetFinalizer(object, nil)
	object.ffiObject.destroy()
}

type FfiConverterNotifier struct{}

var FfiConverterNotifierINSTANCE = FfiConverterNotifier{}

func (c FfiConverterNotifier) Lift(handle C.uint64_t) *Notifier {
	result := &Notifier{
		newFfiObject(
			handle,
			func(handle C.uint64_t, status *C.RustCallStatus) C.uint64_t {
				return C.uniffi_juannovas_sdk_go_fn_clone_notifier(handle, status)
			},
			func(handle C.uint64_t, status *C.RustCallStatus) {
				C.uniffi_juannovas_sdk_go_fn_free_notifier(handle, status)
			},
		),
	}
	runtime.SetFinalizer(result, (*Notifier).Destroy)
	return result
}

func (c FfiConverterNotifier) Read(reader io.Reader) *Notifier {
	return c.Lift(C.uint64_t(readUint64(reader)))
}

func (c FfiConverterNotifier) Lower(value *Notifier) C.uint64_t {
	// TODO: this is bad - all synchronization from ObjectRuntime.go is discarded here,
	// because the handle will be decremented immediately after this function returns,
	// and someone will be left holding onto a non-locked handle.
	handle := value.ffiObject.incrementPointer("*Notifier")
	defer value.ffiObject.decrementPointer()
	return handle
}

func (c FfiConverterNotifier) Write(writer io.Writer, value *Notifier) {
	writeUint64(writer, uint64(c.Lower(value)))
}

func LiftFromExternalNotifier(handle uint64) *Notifier {
	return FfiConverterNotifierINSTANCE.Lift(C.uint64_t(handle))
}

func LowerToExternalNotifier(value *Notifier) uint64 {
	return uint64(FfiConverterNotifierINSTANCE.Lower(value))
}

type FfiDestroyerNotifier struct{}

func (_ FfiDestroyerNotifier) Destroy(value *Notifier) {
	value.Destroy()
}

type CognitoClaims struct {
	Sub      string
	Iss      string
	ClientId string
	TokenUse string
	Exp      uint64
	Username *string
	Iat      *uint64
	Nbf      *uint64
}

func (r *CognitoClaims) Destroy() {
	FfiDestroyerString{}.Destroy(r.Sub)
	FfiDestroyerString{}.Destroy(r.Iss)
	FfiDestroyerString{}.Destroy(r.ClientId)
	FfiDestroyerString{}.Destroy(r.TokenUse)
	FfiDestroyerUint64{}.Destroy(r.Exp)
	FfiDestroyerOptionalString{}.Destroy(r.Username)
	FfiDestroyerOptionalUint64{}.Destroy(r.Iat)
	FfiDestroyerOptionalUint64{}.Destroy(r.Nbf)
}

type FfiConverterCognitoClaims struct{}

var FfiConverterCognitoClaimsINSTANCE = FfiConverterCognitoClaims{}

func (c FfiConverterCognitoClaims) Lift(rb RustBufferI) CognitoClaims {
	return LiftFromRustBuffer[CognitoClaims](c, rb)
}

func (c FfiConverterCognitoClaims) Read(reader io.Reader) CognitoClaims {
	return CognitoClaims{
		FfiConverterStringINSTANCE.Read(reader),
		FfiConverterStringINSTANCE.Read(reader),
		FfiConverterStringINSTANCE.Read(reader),
		FfiConverterStringINSTANCE.Read(reader),
		FfiConverterUint64INSTANCE.Read(reader),
		FfiConverterOptionalStringINSTANCE.Read(reader),
		FfiConverterOptionalUint64INSTANCE.Read(reader),
		FfiConverterOptionalUint64INSTANCE.Read(reader),
	}
}

func (c FfiConverterCognitoClaims) Lower(value CognitoClaims) C.RustBuffer {
	return LowerIntoRustBuffer[CognitoClaims](c, value)
}

func (c FfiConverterCognitoClaims) LowerExternal(value CognitoClaims) ExternalCRustBuffer {
	return RustBufferFromC(LowerIntoRustBuffer[CognitoClaims](c, value))
}

func (c FfiConverterCognitoClaims) Write(writer io.Writer, value CognitoClaims) {
	FfiConverterStringINSTANCE.Write(writer, value.Sub)
	FfiConverterStringINSTANCE.Write(writer, value.Iss)
	FfiConverterStringINSTANCE.Write(writer, value.ClientId)
	FfiConverterStringINSTANCE.Write(writer, value.TokenUse)
	FfiConverterUint64INSTANCE.Write(writer, value.Exp)
	FfiConverterOptionalStringINSTANCE.Write(writer, value.Username)
	FfiConverterOptionalUint64INSTANCE.Write(writer, value.Iat)
	FfiConverterOptionalUint64INSTANCE.Write(writer, value.Nbf)
}

type FfiDestroyerCognitoClaims struct{}

func (_ FfiDestroyerCognitoClaims) Destroy(value CognitoClaims) {
	value.Destroy()
}

type CognitoError struct {
	err error
}

// Convenience method to turn *CognitoError into error
// Avoiding treating nil pointer as non nil error interface
func (err *CognitoError) AsError() error {
	if err == nil {
		return nil
	} else {
		return err
	}
}

func (err CognitoError) Error() string {
	return fmt.Sprintf("CognitoError: %s", err.err.Error())
}

func (err CognitoError) Unwrap() error {
	return err.err
}

// Err* are used for checking error type with `errors.Is`
var ErrCognitoErrorInvalidToken = fmt.Errorf("CognitoErrorInvalidToken")
var ErrCognitoErrorServiceError = fmt.Errorf("CognitoErrorServiceError")

// Variant structs
type CognitoErrorInvalidToken struct {
}

func NewCognitoErrorInvalidToken() *CognitoError {
	return &CognitoError{err: &CognitoErrorInvalidToken{}}
}

func (e CognitoErrorInvalidToken) destroy() {
}

func (err CognitoErrorInvalidToken) Error() string {
	return fmt.Sprint("InvalidToken")
}

func (self CognitoErrorInvalidToken) Is(target error) bool {
	return target == ErrCognitoErrorInvalidToken
}

type CognitoErrorServiceError struct {
}

func NewCognitoErrorServiceError() *CognitoError {
	return &CognitoError{err: &CognitoErrorServiceError{}}
}

func (e CognitoErrorServiceError) destroy() {
}

func (err CognitoErrorServiceError) Error() string {
	return fmt.Sprint("ServiceError")
}

func (self CognitoErrorServiceError) Is(target error) bool {
	return target == ErrCognitoErrorServiceError
}

type FfiConverterCognitoError struct{}

var FfiConverterCognitoErrorINSTANCE = FfiConverterCognitoError{}

func (c FfiConverterCognitoError) Lift(eb RustBufferI) *CognitoError {
	return LiftFromRustBuffer[*CognitoError](c, eb)
}

func (c FfiConverterCognitoError) Lower(value *CognitoError) C.RustBuffer {
	return LowerIntoRustBuffer[*CognitoError](c, value)
}

func (c FfiConverterCognitoError) LowerExternal(value *CognitoError) ExternalCRustBuffer {
	return RustBufferFromC(LowerIntoRustBuffer[*CognitoError](c, value))
}

func (c FfiConverterCognitoError) Read(reader io.Reader) *CognitoError {
	errorID := readUint32(reader)

	switch errorID {
	case 1:
		return &CognitoError{&CognitoErrorInvalidToken{}}
	case 2:
		return &CognitoError{&CognitoErrorServiceError{}}
	default:
		panic(fmt.Sprintf("Unknown error code %d in FfiConverterCognitoError.Read()", errorID))
	}
}

func (c FfiConverterCognitoError) Write(writer io.Writer, value *CognitoError) {
	switch variantValue := value.err.(type) {
	case *CognitoErrorInvalidToken:
		writeInt32(writer, 1)
	case *CognitoErrorServiceError:
		writeInt32(writer, 2)
	default:
		_ = variantValue
		panic(fmt.Sprintf("invalid error value `%v` in FfiConverterCognitoError.Write", value))
	}
}

type FfiDestroyerCognitoError struct{}

func (_ FfiDestroyerCognitoError) Destroy(value *CognitoError) {
	switch variantValue := value.err.(type) {
	case CognitoErrorInvalidToken:
		variantValue.destroy()
	case CognitoErrorServiceError:
		variantValue.destroy()
	default:
		_ = variantValue
		panic(fmt.Sprintf("invalid error value `%v` in FfiDestroyerCognitoError.Destroy", value))
	}
}

type NotificationError struct {
	err error
}

// Convenience method to turn *NotificationError into error
// Avoiding treating nil pointer as non nil error interface
func (err *NotificationError) AsError() error {
	if err == nil {
		return nil
	} else {
		return err
	}
}

func (err NotificationError) Error() string {
	return fmt.Sprintf("NotificationError: %s", err.err.Error())
}

func (err NotificationError) Unwrap() error {
	return err.err
}

// Err* are used for checking error type with `errors.Is`
var ErrNotificationErrorSendFailed = fmt.Errorf("NotificationErrorSendFailed")

// Variant structs
type NotificationErrorSendFailed struct {
}

func NewNotificationErrorSendFailed() *NotificationError {
	return &NotificationError{err: &NotificationErrorSendFailed{}}
}

func (e NotificationErrorSendFailed) destroy() {
}

func (err NotificationErrorSendFailed) Error() string {
	return fmt.Sprint("SendFailed")
}

func (self NotificationErrorSendFailed) Is(target error) bool {
	return target == ErrNotificationErrorSendFailed
}

type FfiConverterNotificationError struct{}

var FfiConverterNotificationErrorINSTANCE = FfiConverterNotificationError{}

func (c FfiConverterNotificationError) Lift(eb RustBufferI) *NotificationError {
	return LiftFromRustBuffer[*NotificationError](c, eb)
}

func (c FfiConverterNotificationError) Lower(value *NotificationError) C.RustBuffer {
	return LowerIntoRustBuffer[*NotificationError](c, value)
}

func (c FfiConverterNotificationError) LowerExternal(value *NotificationError) ExternalCRustBuffer {
	return RustBufferFromC(LowerIntoRustBuffer[*NotificationError](c, value))
}

func (c FfiConverterNotificationError) Read(reader io.Reader) *NotificationError {
	errorID := readUint32(reader)

	switch errorID {
	case 1:
		return &NotificationError{&NotificationErrorSendFailed{}}
	default:
		panic(fmt.Sprintf("Unknown error code %d in FfiConverterNotificationError.Read()", errorID))
	}
}

func (c FfiConverterNotificationError) Write(writer io.Writer, value *NotificationError) {
	switch variantValue := value.err.(type) {
	case *NotificationErrorSendFailed:
		writeInt32(writer, 1)
	default:
		_ = variantValue
		panic(fmt.Sprintf("invalid error value `%v` in FfiConverterNotificationError.Write", value))
	}
}

type FfiDestroyerNotificationError struct{}

func (_ FfiDestroyerNotificationError) Destroy(value *NotificationError) {
	switch variantValue := value.err.(type) {
	case NotificationErrorSendFailed:
		variantValue.destroy()
	default:
		_ = variantValue
		panic(fmt.Sprintf("invalid error value `%v` in FfiDestroyerNotificationError.Destroy", value))
	}
}

type NotificationPriority uint

const (
	NotificationPriorityLow      NotificationPriority = 1
	NotificationPriorityNormal   NotificationPriority = 2
	NotificationPriorityHigh     NotificationPriority = 3
	NotificationPriorityCritical NotificationPriority = 4
)

type FfiConverterNotificationPriority struct{}

var FfiConverterNotificationPriorityINSTANCE = FfiConverterNotificationPriority{}

func (c FfiConverterNotificationPriority) Lift(rb RustBufferI) NotificationPriority {
	return LiftFromRustBuffer[NotificationPriority](c, rb)
}

func (c FfiConverterNotificationPriority) Lower(value NotificationPriority) C.RustBuffer {
	return LowerIntoRustBuffer[NotificationPriority](c, value)
}

func (c FfiConverterNotificationPriority) LowerExternal(value NotificationPriority) ExternalCRustBuffer {
	return RustBufferFromC(LowerIntoRustBuffer[NotificationPriority](c, value))
}
func (FfiConverterNotificationPriority) Read(reader io.Reader) NotificationPriority {
	id := readInt32(reader)
	return NotificationPriority(id)
}

func (FfiConverterNotificationPriority) Write(writer io.Writer, value NotificationPriority) {
	writeInt32(writer, int32(value))
}

type FfiDestroyerNotificationPriority struct{}

func (_ FfiDestroyerNotificationPriority) Destroy(value NotificationPriority) {
}

type FfiConverterOptionalUint64 struct{}

var FfiConverterOptionalUint64INSTANCE = FfiConverterOptionalUint64{}

func (c FfiConverterOptionalUint64) Lift(rb RustBufferI) *uint64 {
	return LiftFromRustBuffer[*uint64](c, rb)
}

func (_ FfiConverterOptionalUint64) Read(reader io.Reader) *uint64 {
	if readInt8(reader) == 0 {
		return nil
	}
	temp := FfiConverterUint64INSTANCE.Read(reader)
	return &temp
}

func (c FfiConverterOptionalUint64) Lower(value *uint64) C.RustBuffer {
	return LowerIntoRustBuffer[*uint64](c, value)
}

func (c FfiConverterOptionalUint64) LowerExternal(value *uint64) ExternalCRustBuffer {
	return RustBufferFromC(LowerIntoRustBuffer[*uint64](c, value))
}

func (_ FfiConverterOptionalUint64) Write(writer io.Writer, value *uint64) {
	if value == nil {
		writeInt8(writer, 0)
	} else {
		writeInt8(writer, 1)
		FfiConverterUint64INSTANCE.Write(writer, *value)
	}
}

type FfiDestroyerOptionalUint64 struct{}

func (_ FfiDestroyerOptionalUint64) Destroy(value *uint64) {
	if value != nil {
		FfiDestroyerUint64{}.Destroy(*value)
	}
}

type FfiConverterOptionalString struct{}

var FfiConverterOptionalStringINSTANCE = FfiConverterOptionalString{}

func (c FfiConverterOptionalString) Lift(rb RustBufferI) *string {
	return LiftFromRustBuffer[*string](c, rb)
}

func (_ FfiConverterOptionalString) Read(reader io.Reader) *string {
	if readInt8(reader) == 0 {
		return nil
	}
	temp := FfiConverterStringINSTANCE.Read(reader)
	return &temp
}

func (c FfiConverterOptionalString) Lower(value *string) C.RustBuffer {
	return LowerIntoRustBuffer[*string](c, value)
}

func (c FfiConverterOptionalString) LowerExternal(value *string) ExternalCRustBuffer {
	return RustBufferFromC(LowerIntoRustBuffer[*string](c, value))
}

func (_ FfiConverterOptionalString) Write(writer io.Writer, value *string) {
	if value == nil {
		writeInt8(writer, 0)
	} else {
		writeInt8(writer, 1)
		FfiConverterStringINSTANCE.Write(writer, *value)
	}
}

type FfiDestroyerOptionalString struct{}

func (_ FfiDestroyerOptionalString) Destroy(value *string) {
	if value != nil {
		FfiDestroyerString{}.Destroy(*value)
	}
}
