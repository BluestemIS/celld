package selfcare

import (
	"fmt"
	"time"
)

// wrongFor is how long a group waits for a host whose update went wrong, counted from the first time. The alert about it
// has fired since then, and the updates of the others must not wait for ever.
const wrongFor = 7 * 24 * time.Hour

// Wrong is an update that has hurt a guest or a machine without a hypervisor. The others of its group install and restart
// nothing meanwhile. A hypervisor has Bad instead, so that the other one stays away from the same packages only.
//
// It ends with a later update that is ok, by itself once nothing of it is left (mend), after wrongFor, or with the word of
// a person (Settle).
type Wrong struct {
	Since   time.Time `json:"since"` // the first one, if several nights went wrong
	Ended   time.Time `json:"ended"` // the check of the last one
	Result  string    `json:"result"`
	Detail  string    `json:"detail,omitempty"`
	Planned []Package `json:"planned,omitempty"`
	Failed  []string  `json:"failed,omitempty"` // units that had failed before
	Well    int       `json:"well,omitempty"`   // looks in a row at which nothing of it was left
}

func (w *Wrong) text() string {
	return fmt.Sprintf("The own update of %s went wrong, and the group of this host waits until %s at most (rhizod care -settled): %s\n",
		w.Since.Local().Format("Mon Jan 2 15:04"), w.Since.Add(wrongFor).Local().Format("Mon Jan 2 15:04"), w.Detail)
}

// noteWrong keeps for the group what the next plan would make it forget.
func (k *Keeper) noteWrong(u *Attempt, good bool, now time.Time) {
	switch {
	case k.cfg.Hypervisor:
	case u.Result == OK || u.Left > 0:
		k.st.Wrong = nil
	case !good:
		w := &Wrong{Since: now, Ended: now, Result: u.Result, Detail: u.Detail, Planned: u.Planned, Failed: u.Failed}
		if k.st.Wrong != nil {
			w.Since = k.st.Wrong.Since
		}
		k.st.Wrong = w
	} // One that installed nothing says nothing new.
}

// mend forgets what went wrong as soon as it is over: for half an hour the host is well, no unit has failed that had not
// before, and a new scan has none of the packages left. There may be no later update that could show it.
func (k *Keeper) mend(sit Situation, now time.Time) {
	w := k.st.Wrong
	if w == nil || k.st.Update != nil && k.st.Update.open() {
		return
	}
	why := "a week has passed"
	if now.Sub(w.Since) <= wrongFor {
		s, err := ReadScan(k.cfg.ScanFile)
		if err != nil || !s.OK || !s.after(w.Ended) || len(s.left(w.Planned)) > 0 || sit.Sick || sit.Blind != "" || len(newOnes(w.Failed, sit.Failed)) > 0 {
			w.Well = 0
			return
		}
		if w.Well++; w.Well < checkTime {
			return
		}
		why = "the host is well and has all of its packages"
	}
	k.st.Wrong = nil
	k.keep()
	k.tell(sit.Host, "selfcare_settled", "ok", why)
}
