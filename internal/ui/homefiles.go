package ui

import (
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/homefiles"
	"github.com/josegonzalez/tidepool/internal/homeseed"
	"github.com/josegonzalez/tidepool/internal/server"
)

// The account's Home files tab (PRD §7.9.2.1, §14.10): the user's own
// home files, which seed their new homes after the template's, and the
// archives they upload, unpacked after both.
const homeFilesPath = "/account/home"

// homeFileForm caps a home file's form: 64 KiB of content, escaped.
const homeFileForm = 256 << 10

// archiveUploadDeadline bounds reading an uploaded archive.
const archiveUploadDeadline = 5 * time.Minute

// homeFilesData is the Home files tab's data.
type homeFilesData struct {
	Tabs   []link
	Notice string
	Error  string
	Files  []homeFileRow
	// MaxFiles and MaxFileKiB are the limits; the add form's values
	// stay after an error, and EditID names the file whose edit failed.
	MaxFiles   int
	MaxFileKiB int
	NewPath    string
	NewMode    string
	NewContent string
	NewSecret  string
	EditID     string
	// Secrets are the names of the user's secret refs, one of which a
	// file can hold the value of instead of content (§7.19).
	Secrets  []string
	Archives []archiveRow
	// Used and Limit are the archives' bytes, as text, and LimitMB and
	// EachMB the limits.
	Used   string
	Limit  string
	EachMB int
}

// homeFileRow is one home file.
type homeFileRow struct {
	ID, Path, Mode, Content string
	// Secret is the secret ref whose value the file holds, and Secrets
	// the refs to choose from.
	Secret  string
	Secrets []string
	Updated dateText
}

// archiveRow is one uploaded archive.
type archiveRow struct {
	ID, Name, Format, Size, SHA256 string
	Uploaded                       dateText
}

// formatBytes writes a size as the page shows it.
func formatBytes(n int64) string {
	switch {
	case n >= 1<<20:
		return strconv.FormatFloat(float64(n)/(1<<20), 'f', 1, 64) + " MB"
	case n >= 1<<10:
		return strconv.FormatFloat(float64(n)/(1<<10), 'f', 1, 64) + " KB"
	}
	return strconv.FormatInt(n, 10) + " B"
}

// homeTabs are the account tabs with Home files current.
func (u *UI) homeTabs(r *http.Request, active string) []link {
	return u.accountTabs(principal(r), active)
}

// homeFilesView lists the user's home files and archives.
func (u *UI) homeFilesView(r *http.Request) (*homeFilesData, error) {
	p := principal(r)
	files, err := u.homes.Files(r.Context(), p.User.ID)
	if err != nil {
		return nil, err
	}
	archives, err := u.homes.Archives(r.Context(), p.User.ID)
	if err != nil {
		return nil, err
	}
	v := &homeFilesData{Tabs: u.homeTabs(r, homeFilesPath), MaxFiles: homeseed.MaxFiles, MaxFileKiB: homeseed.MaxFileBytes >> 10,
		NewMode: homeseed.FormatMode(homeseed.DefaultMode), EachMB: homeseed.MaxArchiveBytes >> 20,
		Limit: formatBytes(homeseed.MaxArchivesBytes)}
	if u.secrets != nil {
		refs, err := u.secrets.UserRefs(r.Context(), p.User.ID)
		if err != nil {
			return nil, err
		}
		for _, ref := range refs {
			v.Secrets = append(v.Secrets, ref.Name)
		}
	}
	for _, f := range files {
		v.Files = append(v.Files, homeFileRow{ID: f.ID, Path: f.Path, Mode: homeseed.FormatMode(f.Mode), Content: f.Content,
			Secret: f.Secret, Secrets: v.Secrets, Updated: dateOf(f.UpdatedAt)})
	}
	var used int64
	for _, a := range archives {
		used += a.Size
		v.Archives = append(v.Archives, archiveRow{ID: a.ID, Name: a.Name, Format: a.Format, Size: formatBytes(a.Size),
			SHA256: a.SHA256, Uploaded: dateOf(a.UploadedAt)})
	}
	v.Used = formatBytes(used)
	return v, nil
}

// homeError is a home files form's error as the page says it.
func homeError(err error) (int, string) {
	if ie, ok := errors.AsType[*homefiles.InputError](err); ok {
		return http.StatusBadRequest, "The " + ie.Field + " " + ie.Msg + "."
	}
	switch {
	case errors.Is(err, homefiles.ErrNotFound):
		return http.StatusNotFound, "That file or archive was already deleted."
	case errors.Is(err, homefiles.ErrPathTaken):
		return http.StatusConflict, "You have a home file with that path already. Edit it instead."
	case errors.Is(err, homefiles.ErrTooManyFiles):
		return http.StatusConflict, "You have " + strconv.Itoa(homeseed.MaxFiles) + " home files, or " +
			strconv.Itoa(homeseed.MaxFilesBytes>>10) + " KiB of them, the most allowed. Delete one first."
	case errors.Is(err, homefiles.ErrArchiveTooLarge):
		return http.StatusRequestEntityTooLarge, "An archive may be at most " + strconv.Itoa(homeseed.MaxArchiveBytes>>20) + " MB."
	case errors.Is(err, homefiles.ErrArchivesFull):
		return http.StatusConflict, "Your archives may hold at most " + strconv.Itoa(homeseed.MaxArchivesBytes>>20) +
			" MB in all. Delete one first."
	case errors.Is(err, homefiles.ErrUploadBusy):
		return http.StatusTooManyRequests, "An archive upload is already in progress. Try again once it is done."
	}
	if fp, ok := errors.AsType[*formProblem](err); ok {
		return fp.status, fp.msg
	}
	return 0, ""
}

// showHome renders the Home files tab: with notice when err is nil, and
// with the error and the form's values otherwise.
func (u *UI) showHome(w http.ResponseWriter, r *http.Request, notice string, err error, form func(*homeFilesData)) {
	v, lerr := u.homeFilesView(r)
	if lerr != nil {
		v, err, form = &homeFilesData{Tabs: u.homeTabs(r, homeFilesPath)}, lerr, nil
	}
	v.Notice = notice
	status := http.StatusOK
	if err != nil {
		var msg string
		if status, msg = homeError(err); status == 0 {
			u.logger.Error("ui: a home files form failed", slog.String("error", err.Error()),
				slog.String("request_id", server.RequestID(r.Context())))
			status, msg = http.StatusInternalServerError, "Something went wrong. Try again; the request ID names the problem in the server log."
		}
		v.Error, v.Notice = msg, ""
		if form != nil {
			form(v)
		}
	}
	u.renderStatus(w, r, status, "account-home", pageData{Title: "Home files", Nav: nav(""), Page: v})
}

// homeNotices are the notices a change redirects to the tab with.
var homeNotices = map[string]string{
	"added":    "The home file is added.",
	"saved":    "The home file is saved.",
	"deleted":  "The home file is deleted.",
	"uploaded": "The archive is uploaded.",
	"removed":  "The archive is deleted.",
}

func (u *UI) homeFilesPage(w http.ResponseWriter, r *http.Request) {
	u.showHome(w, r, homeNotices[r.URL.Query().Get("done")], nil, nil)
}

// homeFileInput reads a home file's form. A file that holds a secret
// has no content of its own.
func homeFileInput(r *http.Request) homeseed.File {
	f := homeseed.File{Path: strings.TrimSpace(r.PostForm.Get("path")), Mode: strings.TrimSpace(r.PostForm.Get("mode")),
		Content: strings.ReplaceAll(r.PostForm.Get("content"), "\r\n", "\n"), Secret: r.PostForm.Get("secret")}
	if f.Secret != "" {
		f.Content = ""
	}
	return f
}

func (u *UI) addHomeFile(w http.ResponseWriter, r *http.Request) {
	if fp := parseForm(w, r, homeFileForm); fp != nil {
		u.showHome(w, r, "", fp, nil)
		return
	}
	in := homeFileInput(r)
	if _, err := u.homes.CreateFile(r.Context(), principal(r).User.ID, in); err != nil {
		u.showHome(w, r, "", err, func(v *homeFilesData) {
			v.NewPath, v.NewMode, v.NewContent, v.NewSecret = in.Path, in.Mode, in.Content, in.Secret
		})
		return
	}
	seeOther(w, homeFilesPath+"?done=added")
}

func (u *UI) saveHomeFile(w http.ResponseWriter, r *http.Request) {
	if fp := parseForm(w, r, homeFileForm); fp != nil {
		u.showHome(w, r, "", fp, nil)
		return
	}
	in, id := homeFileInput(r), chi.URLParam(r, "id")
	_, err := u.homes.UpdateFile(r.Context(), principal(r).User.ID, id,
		homefiles.Change{Path: &in.Path, Mode: &in.Mode, Content: &in.Content, Secret: &in.Secret})
	if err != nil {
		u.showHome(w, r, "", err, func(v *homeFilesData) {
			v.EditID = id
			for i := range v.Files {
				if v.Files[i].ID == id {
					v.Files[i].Path, v.Files[i].Mode, v.Files[i].Content, v.Files[i].Secret = in.Path, in.Mode, in.Content, in.Secret
				}
			}
		})
		return
	}
	seeOther(w, homeFilesPath+"?done=saved")
}

func (u *UI) deleteHomeFile(w http.ResponseWriter, r *http.Request) {
	if err := u.homes.DeleteFile(r.Context(), principal(r).User.ID, chi.URLParam(r, "id")); err != nil {
		u.showHome(w, r, "", err, nil)
		return
	}
	seeOther(w, homeFilesPath+"?done=deleted")
}

// uploadArchive stores the archive a multipart form sends in its
// archive field, named by its file name.
func (u *UI) uploadArchive(w http.ResponseWriter, r *http.Request) {
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "multipart/form-data" {
		u.showHome(w, r, "", &formProblem{http.StatusUnsupportedMediaType, "The archive must be sent as multipart/form-data."}, nil)
		return
	}
	// The archive, and room for the form's other parts.
	server.LimitBody(w, r, homeseed.MaxArchiveBytes+64<<10)
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(archiveUploadDeadline))
	mr, err := r.MultipartReader()
	if err != nil {
		u.showHome(w, r, "", &formProblem{http.StatusBadRequest, "The form could not be read."}, nil)
		return
	}
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			u.showHome(w, r, "", &formProblem{http.StatusBadRequest, "Choose an archive to upload."}, nil)
			return
		}
		if err != nil {
			u.showHome(w, r, "", readProblem(err), nil)
			return
		}
		if part.FormName() != "archive" {
			_ = part.Close()
			continue
		}
		name := path.Base(strings.ReplaceAll(part.FileName(), "\\", "/"))
		if name == "." || name == "/" {
			name = ""
		}
		_, err = u.homes.AddArchive(r.Context(), principal(r).User.ID, name, part)
		_ = part.Close()
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			err = homefiles.ErrArchiveTooLarge
		}
		if err != nil {
			u.showHome(w, r, "", err, nil)
			return
		}
		seeOther(w, homeFilesPath+"?done=uploaded")
		return
	}
}

// readProblem is a multipart form that couldn't be read.
func readProblem(err error) *formProblem {
	if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
		return &formProblem{http.StatusRequestEntityTooLarge, "An archive may be at most " +
			strconv.Itoa(homeseed.MaxArchiveBytes>>20) + " MB."}
	}
	return &formProblem{http.StatusBadRequest, "The form could not be read."}
}

func (u *UI) deleteArchive(w http.ResponseWriter, r *http.Request) {
	if err := u.homes.DeleteArchive(r.Context(), principal(r).User.ID, chi.URLParam(r, "id")); err != nil {
		u.showHome(w, r, "", err, nil)
		return
	}
	seeOther(w, homeFilesPath+"?done=removed")
}
