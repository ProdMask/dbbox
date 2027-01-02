package engine

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

type templateFile struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
}

// syncTemplateFiles lists the files in dataDir and writes them to the disk as
// far as the system lets us. Without that a power loss could leave empty files
// behind a complete .made.
func syncTemplateFiles(dataDir string) ([]templateFile, error) {
	var files []templateFile
	err := filepath.WalkDir(dataDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		flag := os.O_RDWR
		if d.IsDir() {
			flag = os.O_RDONLY
		}
		if f, err := os.OpenFile(p, flag, 0); err == nil {
			_ = f.Sync()
			_ = f.Close()
		}
		if !d.Type().IsRegular() {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dataDir, p)
		files = append(files, templateFile{Path: filepath.ToSlash(rel), Size: fi.Size()})
		return err
	})
	return files, err
}

// readTemplate returns the .made file of a template folder. ok is false when it
// is missing or when a file of the template is missing or has another size.
func readTemplate(tplDir string) (marker templateMadeMarker, ok bool) {
	data, err := os.ReadFile(filepath.Join(tplDir, templateMadeSentinel))
	if err != nil || json.Unmarshal(data, &marker) != nil || len(marker.Files) == 0 {
		return marker, false
	}
	for _, want := range marker.Files {
		fi, err := os.Lstat(filepath.Join(tplDir, "data", filepath.FromSlash(want.Path)))
		if err != nil || !fi.Mode().IsRegular() || fi.Size() != want.Size {
			return marker, false
		}
	}
	return marker, true
}

// TemplateMadeAt returns when the template with this data folder was made, or
// the zero time.
func TemplateMadeAt(tplDataDir string) time.Time {
	marker, _ := readTemplate(filepath.Dir(tplDataDir))
	return marker.CreatedAt
}
