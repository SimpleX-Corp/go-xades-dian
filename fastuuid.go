package xades

import (
	"sync/atomic"
	"time"
	"unsafe"
)

// Ultra-fast UUID v4 generator using xorshift128+ PRNG.
// Thread-safe via atomic sequence counter.

var (
	uuidState0 uint64
	uuidState1 uint64
	uuidSeq    uint64
)

func init() {
	now := uint64(time.Now().UnixNano())
	uuidState0 = now ^ 0x5DEECE66D
	uuidState1 = now ^ uint64(uintptr(unsafe.Pointer(&uuidSeq))) ^ 0x123456789ABCDEF
	if uuidState0 == 0 {
		uuidState0 = 0xDEADBEEFCAFEBABE
	}
	if uuidState1 == 0 {
		uuidState1 = 0xCAFEBABEDEADBEEF
	}
}

func fastRand64() uint64 {
	seq := atomic.AddUint64(&uuidSeq, 1)
	s0 := uuidState0 ^ seq
	s1 := uuidState1 ^ (seq << 32)
	s1 ^= s1 << 23
	s1 ^= s1 >> 17
	s1 ^= s0
	s1 ^= s0 >> 26
	return s0 + s1
}

// fastUUID generates a UUID v4 string.
func fastUUID() string {
	const hexDigits = "0123456789abcdef"
	var buf [36]byte

	r0 := fastRand64()
	r1 := fastRand64()
	r0 = (r0 & 0xFFFFFFFFFFFF0FFF) | 0x0000000000004000
	r1 = (r1 & 0x3FFFFFFFFFFFFFFF) | 0x8000000000000000

	buf[0] = hexDigits[(r0>>60)&0xf]
	buf[1] = hexDigits[(r0>>56)&0xf]
	buf[2] = hexDigits[(r0>>52)&0xf]
	buf[3] = hexDigits[(r0>>48)&0xf]
	buf[4] = hexDigits[(r0>>44)&0xf]
	buf[5] = hexDigits[(r0>>40)&0xf]
	buf[6] = hexDigits[(r0>>36)&0xf]
	buf[7] = hexDigits[(r0>>32)&0xf]
	buf[8] = '-'
	buf[9] = hexDigits[(r0>>28)&0xf]
	buf[10] = hexDigits[(r0>>24)&0xf]
	buf[11] = hexDigits[(r0>>20)&0xf]
	buf[12] = hexDigits[(r0>>16)&0xf]
	buf[13] = '-'
	buf[14] = hexDigits[(r0>>12)&0xf]
	buf[15] = hexDigits[(r0>>8)&0xf]
	buf[16] = hexDigits[(r0>>4)&0xf]
	buf[17] = hexDigits[r0&0xf]
	buf[18] = '-'
	buf[19] = hexDigits[(r1>>60)&0xf]
	buf[20] = hexDigits[(r1>>56)&0xf]
	buf[21] = hexDigits[(r1>>52)&0xf]
	buf[22] = hexDigits[(r1>>48)&0xf]
	buf[23] = '-'
	buf[24] = hexDigits[(r1>>44)&0xf]
	buf[25] = hexDigits[(r1>>40)&0xf]
	buf[26] = hexDigits[(r1>>36)&0xf]
	buf[27] = hexDigits[(r1>>32)&0xf]
	buf[28] = hexDigits[(r1>>28)&0xf]
	buf[29] = hexDigits[(r1>>24)&0xf]
	buf[30] = hexDigits[(r1>>20)&0xf]
	buf[31] = hexDigits[(r1>>16)&0xf]
	buf[32] = hexDigits[(r1>>12)&0xf]
	buf[33] = hexDigits[(r1>>8)&0xf]
	buf[34] = hexDigits[(r1>>4)&0xf]
	buf[35] = hexDigits[r1&0xf]

	return string(buf[:])
}
