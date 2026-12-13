//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

// fatalBox 在 GUI 子系统里没有控制台，启动失败时弹一个原生对话框，
// 否则用户双击后只会看到"什么都没发生"。
func fatalBox(title, text string) {
	dll := syscall.NewLazyDLL("user32.dll")
	proc := dll.NewProc("MessageBoxW")
	toPtr := func(s string) uintptr {
		p, _ := syscall.UTF16PtrFromString(s)
		return uintptr(unsafe.Pointer(p))
	}
	const mbIconError = 0x10
	_, _, _ = proc.Call(0, toPtr(text), toPtr(title), mbIconError)
}
