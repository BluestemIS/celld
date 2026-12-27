package durable

import "os"

// Publish writes a file that every user may read, such as metrics, in one step. Unlike Replace it does not wait for the
// disk. The mode does not depend on the umask of the service.
func Publish(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
