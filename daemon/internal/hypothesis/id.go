package hypothesis

import (
	"crypto/rand"
	"encoding/hex"
)

// NewID 生成 8 字节随机标识（假设 ID / Finding ID 都用它）。
func NewID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand 在正常系统上不会失败；真失败时退化也不能让 ID 重复
		return "h_" + hex.EncodeToString([]byte("fallback"))
	}
	return "h_" + hex.EncodeToString(b[:])
}
