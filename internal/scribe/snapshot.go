package scribe

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

// openSnapshotFile checks the path before opening and the file descriptor
// afterwards. Nonblocking open also covers replacement by a FIFO between them.
func openSnapshotFile(path string) (*os.File, os.FileInfo, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil, errors.New("expected a regular file")
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err = file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		file.Close()
		if err != nil {
			return nil, nil, err
		}
		return nil, nil, errors.New("expected a regular file")
	}
	return file, info, nil
}

func checkSnapshotFile(file *os.File, before os.FileInfo) error {
	after, err := file.Stat()
	if err != nil {
		return err
	}
	if before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return errors.New("snapshot changed while reading")
	}
	return nil
}

func readLocalSnapshot(path string, maxSize int64) ([]byte, error) {
	file, info, err := openSnapshotFile(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	size := info.Size()
	if size <= 0 || size > maxSize {
		return nil, fmt.Errorf("file size must be between 1 byte and %d MiB", maxSize>>20)
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(file, data); err != nil {
		return nil, err
	}
	if err := checkSnapshotFile(file, info); err != nil {
		return nil, err
	}
	return data, nil
}
