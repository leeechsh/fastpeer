package userdaemon

import "errors"

var unsupported = errors.New("Windows 使用系统服务")

func Dir() string                       { return "" }
func Init() error                       { return nil }
func Stopped() bool                     { return false }
func Start() error                      { return unsupported }
func Stop() error                       { return unsupported }
func Supervise() error                  { return unsupported }
func Setup(string, bool) error          { return unsupported }
func Exclusive(func() error) error      { return unsupported }
func Trusted(string) error              { return unsupported }
func DetachUpdate(string, string) error { return unsupported }
