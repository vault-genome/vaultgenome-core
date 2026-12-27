// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/trust"
)

// Everything a person reads on the page is written here, in plain words: no
// measurement, no gate, no attestation. A word of it that a bank clerk would
// have to ask about is a bug.

func tr(lang, ru, en string) string {
	if lang == "ru" {
		return ru
	}
	return en
}

// Tones of a line on the page. limit is what the platform cannot prove: it is
// shown and it does not count against the server.
const (
	toneOK    = "ok"
	toneWarn  = "warn"
	toneBad   = "bad"
	toneLimit = "limit"
	toneInfo  = "info"
)

// CheckLine is one statement of what was checked.
type CheckLine struct {
	Tone  string `json:"tone"`
	Title string `json:"title"`
	Text  string `json:"text"`
}

// JournalLine is one record of the journal in plain words.
type JournalLine struct {
	Index   int       `json:"index"`
	At      time.Time `json:"at"`
	Tone    string    `json:"tone"`
	Text    string    `json:"text"`
	Minor   bool      `json:"minor"`
	Request string    `json:"request,omitempty"`
}

// PersonLine is one person who has access.
type PersonLine struct {
	Name         string `json:"name"`
	Role         string `json:"role"`
	PublicKeyHex string `json:"public_key_hex"`
	HoldsStop    bool   `json:"holds_stop"`
	You          bool   `json:"you"`
}

// RestoreLine is the last restore check, read from the journal.
type RestoreLine struct {
	At      time.Time `json:"at"`
	OK      bool      `json:"ok"`
	Seconds float64   `json:"seconds,omitempty"` // 0 where it is not known
	Level   string    `json:"level,omitempty"`
	Matched int       `json:"matched,omitempty"`
	// Stopped says the emergency stop refused it, which is not a failure.
	Stopped bool `json:"stopped,omitempty"`
}

// Overview is the whole page's content.
type Overview struct {
	ServerID    string        `json:"server_id"`
	ServerLabel string        `json:"server_label"`
	Where       string        `json:"where"`
	Version     string        `json:"version"`
	Verdict     string        `json:"verdict"`
	Headline    string        `json:"headline"`
	Subline     string        `json:"subline"`
	CheckedAt   *time.Time    `json:"checked_at,omitempty"`
	Lines       []CheckLine   `json:"lines"`
	Journal     []JournalLine `json:"journal"`
	JournalAll  int           `json:"journal_all"`
	People      []PersonLine  `json:"people"`
	You         string        `json:"you"`
	YourRole    string        `json:"your_role"`
	CanRestore  bool          `json:"can_restore"`
	CanStop     bool          `json:"can_stop"`
	CanInvite   bool          `json:"can_invite"`
	Stopped     bool          `json:"stopped"` // or it has no stop list: either way a lift is what lets it give out again
	StopReason  string        `json:"stop_reason,omitempty"`
	StopSerial  uint64        `json:"stop_serial"` // the list a lift is of, 0 where there is none
	CanMove     bool          `json:"can_move"`
	Targets     []TargetLine  `json:"targets"`
	AllServers  []TargetLine  `json:"all_servers"`
	Trial       *TrialLine    `json:"trial,omitempty"`
	Checking    bool          `json:"checking,omitempty"` // a check that a page asked for is under way
	Note        string        `json:"note,omitempty"`     // what went wrong beside what was asked for
	Shown       uint64        `json:"shown"`              // Acts.Shown
}

// TrialLine is a test of bringing the model back, as the page shows it at any
// stage: Done says that the model came back, and Failed why it did not.
type TrialLine struct {
	Stage    string  `json:"stage,omitempty"`
	Step     int     `json:"step"`
	Steps    int     `json:"steps"`
	Over     bool    `json:"over,omitempty"`
	At       string  `json:"at,omitempty"` // when it was over
	Done     string  `json:"done,omitempty"`
	Failed   string  `json:"failed,omitempty"`
	Fixtures int     `json:"fixtures,omitempty"`
	Seconds  float64 `json:"seconds,omitempty"`
}

// TargetLine is another server this person holds a pass for.
type TargetLine struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

// otherServers are the servers this person may move a model to: those where
// they have full access.
func (a *App) otherServers(s *server) []*server {
	var out []*server
	for _, other := range a.Servers() {
		if other.id != s.id && other.you.Role == console.RoleOwner {
			out = append(out, other)
		}
	}
	return out
}

func roleText(lang string, r console.Role) string {
	switch r {
	case console.RolePeer:
		return tr(lang, "сервер, только на время переноса", "a server, for the time of a move only")
	case console.RoleOwner:
		return tr(lang, "полный доступ", "full access")
	case console.RoleOperator:
		return tr(lang, "просмотр и проверки", "view and run checks")
	default:
		return tr(lang, "только просмотр", "view only")
	}
}

// chipMaker names who signed for the family.
func chipMaker(p tee.Provider) string {
	switch p {
	case tee.ProviderGCPTDX:
		return "Intel"
	case tee.ProviderSimulated:
		return "(simulated)"
	default:
		return "AMD"
	}
}

// makerHost is where the maker of the family's chips says which are its own.
func makerHost(p tee.Provider) string {
	if p == tee.ProviderGCPTDX {
		return "api.trustedservices.intel.com"
	}
	return "kdsintf.amd.com"
}

func whereText(lang string, p tee.Provider) string {
	switch p {
	case tee.ProviderAWSSEVSNP:
		return tr(lang, "Amazon Web Services, защищённый сервер AMD", "Amazon Web Services, AMD confidential server")
	case tee.ProviderGCPSEVSNP, tee.ProviderGCPSEVSNPVTPM:
		return tr(lang, "Google Cloud, защищённый сервер AMD", "Google Cloud, AMD confidential server")
	case tee.ProviderGCPTDX:
		return tr(lang, "Google Cloud, защищённый сервер Intel", "Google Cloud, Intel confidential server")
	case tee.ProviderAzureSEVSNP:
		return tr(lang, "Microsoft Azure, защищённый сервер AMD", "Microsoft Azure, AMD confidential server")
	case tee.ProviderSimulated:
		return tr(lang, "Учебный режим: настоящего чипа нет", "Training mode: no real chip")
	}
	return string(p)
}

// overview puts together what the page shows, from what was verified here.
func (a *App) overview(s *server, lang string) Overview {
	s.mu.Lock()
	last, lastErr, unproven, shown := s.last, s.lastErr, s.unproven, s.shown
	events, first, read, journalErr, wrong := s.events, s.first, s.read, s.journalErr, s.wrong
	stop, taken := s.stopNow()
	holds, held := s.holder()
	checking, trial := s.looking != nil, trialLine(lang, s.trial)
	s.mu.Unlock()

	mine := a.publicKeyHex()
	o := Overview{ServerID: s.id, ServerLabel: s.pass.ServerLabel, Where: whereText(lang, s.provider), Shown: shown, Checking: checking, Trial: trial,
		You: s.you.Name, YourRole: roleText(lang, s.you.Role), Lines: []CheckLine{}, Journal: []JournalLine{}, People: []PersonLine{},
		CanRestore: s.you.Role.CanRestore(), CanInvite: s.you.Role.CanAdminister(), Targets: []TargetLine{}, AllServers: []TargetLine{}}
	for _, other := range a.Servers() {
		o.AllServers = append(o.AllServers, TargetLine{ID: other.id, Label: other.pass.ServerLabel})
	}
	holder := ""
	if last != nil {
		at := last.At
		o.CheckedAt = &at
		o.Version = last.State.Version
		for _, p := range last.State.People {
			line := PersonLine{Name: p.Name, Role: roleText(lang, p.Role), PublicKeyHex: p.PublicKeyHex, You: p.PublicKeyHex == mine}
			if line.HoldsStop = p.PublicKeyHex == stop.HolderPublicKeyHex; line.HoldsStop {
				holder = p.Name
			}
			o.People = append(o.People, line)
		}
	}
	// A stop asks for no proof of the server, and waits for no answer of it: it
	// can be ordered from the start, by whoever held it when that was last known,
	// and by an owner where that is not known: nobody else is ever given it. Its
	// lifting asks for both.
	if o.CanStop = holds == mine; !held {
		o.CanStop = s.you.Role == console.RoleOwner
	}
	if stop != nil {
		if stop.HolderPublicKeyHex == mine {
			holder = s.you.Name
		}
		o.Stopped, o.StopReason, o.StopSerial = stop.StopAll || noList(stop) && unproven == nil, stop.Reason, stop.Serial
		o.CanStop = o.CanStop && !(stop.StopAll && unproven != nil)
		o.CanMove = o.CanStop && !stop.StopAll && stop.Error == "" && unproven == nil
	}
	for i := range events {
		if line, ok := describe(events[i], first+i, lang); ok {
			o.Journal = append(o.Journal, line)
		}
	}
	// Newest first on the page.
	for i, j := 0, len(o.Journal)-1; i < j; i, j = i+1, j-1 {
		o.Journal[i], o.Journal[j] = o.Journal[j], o.Journal[i]
	}
	o.JournalAll = len(events)

	var refused *apiError
	before := "" // what is under a headline that is not of now
	if last != nil {
		before = tr(lang, " Ниже то, что было подтверждено в последний раз.", " Below is what was last proved.")
	}
	switch {
	case unproven != nil:
		o.Verdict = "unproven"
		o.Headline = tr(lang, "Сервер не подтвердил себя", "The server did not prove itself")
		o.Subline = tr(lang, "Подпись чипа не сошлась. Не доверяйте этому серверу и сообщите в ИТ-отдел.", "The chip's signature did not check out. Do not trust this server and tell your IT department.")
		o.Lines = append(o.Lines, CheckLine{toneBad, tr(lang, "Подпись чипа не сошлась", "The chip's signature did not check out"), plainError(lang, unproven)})
	case errors.Is(lastErr, tee.ErrUnreachable):
		maker := chipMaker(s.provider)
		o.Verdict = "unverified"
		o.Headline = tr(lang, "Сейчас сервер не проверить", "The server cannot be checked now")
		o.Subline = tr(lang, "Не отвечает служба "+maker+", которая подтверждает чипы. О самом сервере это ничего не говорит.", "The "+maker+" service that vouches for its chips does not answer. That says nothing about the server itself.") + before
		o.Lines = append(o.Lines, CheckLine{toneWarn, tr(lang, "Служба "+maker+" не ответила", "The "+maker+" service did not answer"),
			tr(lang, "Сообщите в ИТ-отдел: с вашего компьютера должен открываться адрес "+makerHost(s.provider)+".", "Tell your IT department: your computer must be able to reach "+makerHost(s.provider)+".")})
	case errors.As(lastErr, &refused):
		o.Verdict = "offline"
		o.Headline = tr(lang, "Сервер не дал себя проверить", "The server did not let itself be checked")
		o.Subline = plainError(lang, lastErr) + before
		o.Lines = append(o.Lines, CheckLine{toneBad, tr(lang, "Сервер отказал в проверке", "The server refused the check"), plainError(lang, lastErr)})
	case lastErr != nil:
		o.Verdict = "offline"
		o.Headline = tr(lang, "Нет связи с сервером", "No connection to the server")
		o.Subline = tr(lang, "Сервер не ответил.", "The server did not answer.") + before
		o.Lines = append(o.Lines, CheckLine{toneBad, tr(lang, "Сервер не ответил", "The server did not answer"), plainError(lang, lastErr)})
	case last == nil:
		o.Verdict = "unknown"
		o.Headline = tr(lang, "Сервер проверяется", "The server is being checked")
		o.Subline = tr(lang, "Ответ появится здесь сам.", "The answer will appear here by itself.")
	}
	if unproven != nil || last == nil {
		if !taken.IsZero() {
			o.Lines = append(o.Lines, stopLine(lang, *stop, holder, taken))
		}
		return o
	}

	journalRead := journalErr == nil && read == last.n
	if wrong != nil {
		journalErr = wrong // it stays, whatever the last reading came to
	}
	o.Lines = append(o.Lines, CheckLine{toneOK,
		tr(lang, "Сервер настоящий", "The server is genuine"),
		tr(lang,
			fmt.Sprintf("Защищённый чип %s внутри сервера подписал ответ на случайный вопрос вашего компьютера. Подделать такую подпись нельзя. Проверка сделана на вашем компьютере, а не на сервере.", chipMaker(s.provider)),
			fmt.Sprintf("The protected %s chip inside the server signed its answer to a random question from your computer. That signature cannot be forged. The check ran on your computer, not on the server.", chipMaker(s.provider)))})
	o.Lines = append(o.Lines, bootLine(lang, s.provider),
		journalLine(lang, journalErr, read < last.n, first, len(events)),
		restoreLine(lang, lastRestore(events), stop.StopAll, journalRead, o.CanRestore, first, len(events)),
		stopLine(lang, *stop, holder, taken))
	others := a.otherServers(s)
	if len(others) == 0 {
		o.Lines = append(o.Lines, CheckLine{toneWarn, tr(lang, "Второго сервера нет", "There is no second server"),
			tr(lang, "Если этот сервер выйдет из строя, модель некуда перенести. Попросите ИТ-отдел развернуть второй и прислать вам на него пропуск.", "If this server fails, there is nowhere to move the model. Ask your IT department to deploy a second one and send you a pass for it.")})
	} else {
		names := make([]string, 0, len(others))
		for _, other := range others {
			names = append(names, other.pass.ServerLabel)
			o.Targets = append(o.Targets, TargetLine{ID: other.id, Label: other.pass.ServerLabel})
		}
		o.Lines = append(o.Lines, CheckLine{toneOK, tr(lang, "Есть куда перенести модель", "There is somewhere to move the model"),
			tr(lang, "Второй сервер: "+strings.Join(names, ", ")+". Перед переносом он снова докажет чипом, что настоящий.", "Second server: "+strings.Join(names, ", ")+". Before a move it proves again with its chip that it is genuine.")})
	}

	warns := 0
	for _, l := range o.Lines {
		if l.Tone == toneWarn || l.Tone == toneBad {
			warns++
		}
	}
	switch {
	case o.Verdict != "": // what is shown is not of now
	case noList(stop):
		o.Verdict = "stopped"
		o.Headline = tr(lang, "Сервер ничего не выдаёт", "The server gives out nothing")
		o.Subline = tr(lang, "На нём нет решения об аварийной остановке. Рабочая модель банка при этом не выключается.", "It has no decision on the emergency stop. The bank's running model is not switched off by this.")
	case stop.Error != "":
		o.Verdict = "stopped"
		o.Headline = tr(lang, "Сервер ничего не выдаёт", "The server gives out nothing")
		o.Subline = tr(lang, "Он не может прочитать действующее решение об аварийной остановке. Рабочая модель банка при этом не выключается.", "It cannot read the decision on the emergency stop that is in force. The bank's running model is not switched off by this.")
	case stop.StopAll:
		o.Verdict = "stopped"
		o.Headline = tr(lang, "Выдача остановлена", "Release is stopped")
		o.Subline = tr(lang, "Сервер не выдаёт ключи от модели. Рабочая модель банка при этом не выключается.", "The server gives out no keys to the model. The bank's running model is not switched off by this.")
	case warns > 0:
		o.Verdict = "attention"
		o.Headline = tr(lang, fmt.Sprintf("Работает. Замечаний: %d", warns), fmt.Sprintf("Working. Items to review: %d", warns))
		o.Subline = tr(lang, "Модель ИИ защищена, сервер подтвердил себя чипом. Ниже написано, что исправить.", "The AI model is protected and the server proved itself with its chip. See below what to fix.")
	default:
		o.Verdict = "ok"
		o.Headline = tr(lang, "Всё в порядке", "All is well")
		o.Subline = tr(lang, "Модель ИИ защищена, сервер подтвердил себя чипом.", "The AI model is protected and the server proved itself with its chip.")
	}
	return o
}

// restoreLine says how the last restore check went, as the journal has it. can
// says that this person may begin one.
func restoreLine(lang string, last *RestoreLine, stopped, read, can bool, first, checked int) CheckLine {
	press := tr(lang, "Её запускает тот, кому разрешены проверки.", "Whoever may run checks begins it.")
	if can {
		press = tr(lang, "Нажмите «Проверить возврат модели».", "Press “Test bringing the model back”.")
	}
	switch {
	case last == nil && !read:
		return CheckLine{toneInfo, tr(lang, "Проверялся ли возврат модели, пока не известно", "Whether bringing the model back was checked is not known yet"),
			tr(lang, "Это видно из журнала, а он ещё не прочитан.", "The journal shows it, and it has not been read yet.")}
	case last == nil && first > 0:
		return CheckLine{toneWarn, tr(lang, "Возврат модели давно не проверялся", "Bringing the model back has not been checked lately"),
			tr(lang, fmt.Sprintf("Среди последних записей журнала (%d) такой проверки нет. ", checked), fmt.Sprintf("The journal's newest records (%d) have no such check. ", checked)) + press}
	case last == nil:
		return CheckLine{toneWarn, tr(lang, "Возврат модели ещё не проверялся", "Bringing the model back has not been checked"), press}
	case last.OK && last.Level == "EQUIVALENT":
		return CheckLine{toneOK, tr(lang, "Модель возвращается в пределах допуска", "The model comes back within tolerance"),
			tr(lang,
				fmt.Sprintf("Последняя проверка %s: контрольных ответов в пределах допуска %d", humanTime(last.At), last.Matched),
				fmt.Sprintf("Last check %s: %d control answers within tolerance", humanTime(last.At), last.Matched)) + tookText(lang, last.Seconds)}
	case last.OK:
		return CheckLine{toneOK, tr(lang, "Модель возвращается точно такой же", "The model comes back exactly the same"),
			tr(lang,
				fmt.Sprintf("Последняя проверка %s: совпало %d из %d контрольных ответов", humanTime(last.At), last.Matched, last.Matched),
				fmt.Sprintf("Last check %s: %d of %d control answers matched", humanTime(last.At), last.Matched, last.Matched)) + tookText(lang, last.Seconds)}
	case stopped:
		return CheckLine{toneInfo, tr(lang, "Возврат модели сейчас запрещён", "Bringing the model back is forbidden now"), tr(lang, "Так и должно быть: включена аварийная остановка.", "As it should be: the emergency stop is on.")}
	case last.Stopped:
		return CheckLine{toneWarn, tr(lang, "Возврат модели давно не проверялся", "Bringing the model back has not been checked lately"), tr(lang, "Последнюю проверку запретила аварийная остановка. Теперь она снята. ", "The emergency stop forbade the last check. It is lifted now. ") + press}
	}
	return CheckLine{toneBad, tr(lang, "Последняя проверка возврата не прошла", "The last check of bringing the model back failed"), tr(lang, "Модель не вернулась или не совпала с оригиналом. Подробности в журнале. Сообщите в ИТ-отдел.", "The model did not come back or did not match the original. See the journal for details and tell your IT department.")}
}

// tookText ends the sentence on a restore check with how long it took, where
// that is known.
func tookText(lang string, took float64) string {
	if took == 0 {
		return "."
	}
	return tr(lang, ", заняла "+seconds(took)+" с.", ", in "+seconds(took)+" s.")
}

// stopLine says how the emergency stop stands. holder is who holds it, empty
// where the server does not let them in, and taken is when the server took it,
// where no check has shown it since.
func stopLine(lang string, stop console.StopState, holder string, taken time.Time) CheckLine {
	since := ""
	if !taken.IsZero() {
		since = tr(lang, " Сервер принял это решение "+humanTime(taken)+" и с тех пор ещё не проверялся.", " The server took this decision "+humanTime(taken)+" and has not been checked since.")
	}
	switch {
	case noList(&stop):
		who := tr(lang, "тот, у кого кнопка, а его нет в списке этого сервера", "the holder of the stop button, who is not on this server's list,")
		if holder != "" {
			who = holder
		}
		return CheckLine{toneBad, tr(lang, "Решения об аварийной остановке нет", "There is no decision on the emergency stop"),
			tr(lang, "Была ли она включена, сервер не знает, и пока решения нет, ничего не выдаёт. Разрешить выдачу кнопкой «Снять остановку» может только "+who+".",
				"The server does not know whether it was on, and gives out nothing until there is a decision. Only "+who+" can let it give out again, with “Lift the stop”.")}
	case stop.Error != "":
		return CheckLine{toneBad, tr(lang, "Аварийная остановка не читается", "The emergency stop cannot be read"), tr(lang, "Пока это так, сервер ничего не выдаёт. Сообщите в ИТ-отдел.", "While this lasts the server gives out nothing. Tell your IT department.")}
	case stop.StopAll && holder == "":
		return CheckLine{toneBad, tr(lang, "Аварийная остановка включена", "The emergency stop is on"),
			tr(lang, "Сервер не выдаёт ключи от модели. Снять остановку может только тот, у кого кнопка, а его нет в списке этого сервера.", "The server gives out no keys to the model. Only the holder of the stop button can lift the stop, and they are not on this server's list.") + since}
	case stop.StopAll:
		return CheckLine{toneBad, tr(lang, "Аварийная остановка включена", "The emergency stop is on"),
			tr(lang, "Сервер не выдаёт ключи от модели. Снять остановку может только "+holder+".", "The server gives out no keys to the model. Only "+holder+" can lift the stop.") + since}
	case stop.HolderPublicKeyHex != "" && holder == "":
		return CheckLine{toneOK, tr(lang, "Аварийная остановка готова", "The emergency stop is ready"),
			tr(lang, "Кнопка у человека, которого нет в списке этого сервера. Ключ от неё есть только на его компьютере, на сервере его нет.", "The button belongs to someone who is not on this server's list. Its key is only on their computer, not on the server.") + since}
	case stop.HolderPublicKeyHex == "":
		return CheckLine{toneWarn, tr(lang, "Аварийной остановки ни у кого нет", "Nobody holds the emergency stop"), tr(lang, "Её получает первый человек с полным доступом.", "The first person with full access receives it.")}
	}
	return CheckLine{toneOK, tr(lang, "Аварийная остановка готова", "The emergency stop is ready"),
		tr(lang, "Кнопка у: "+holder+". Ключ от неё есть только на компьютере этого человека, на сервере его нет.", "The button belongs to: "+holder+". Its key is only on that person's computer, not on the server.") + since}
}

// bootLine says what the chip vouches for beyond the firmware.
func bootLine(lang string, p tee.Provider) CheckLine {
	if tee.QuotesTheBoot(p) {
		return CheckLine{toneOK, tr(lang, "Система сервера подтверждена", "The server's system is proved"),
			tr(lang, "Чип подтвердил и прошивку, и операционную систему. Они такие же, как в день установки.", "The chip proved both the firmware and the operating system. They are as they were on the day of installation.")}
	}
	return CheckLine{toneLimit, tr(lang, "Чип подтвердил прошивку, но не систему", "The chip proved the firmware, not the system"),
		tr(lang, "На этом типе сервера чип не проверяет операционную систему. Это ограничение типа сервера, а не поломка. Там, где это важно, выбирайте Google Cloud или Azure.", "On this type of server the chip does not check the operating system. That is a limit of the server type, not a fault. Where it matters, choose Google Cloud or Azure.")}
}

// journalLine says how far the journal was verified here: the records from
// first on, checked of them. reading says that what the shown check names has
// not been read to its end.
func journalLine(lang string, err error, reading bool, first, checked int) CheckLine {
	stays := tellIT(lang) + tr(lang, " Так здесь и останется, пока вы не откроете новый пропуск на этот сервер.", " This stays here until you open a new pass for this server.")
	var shorter *shorterJournal
	if errors.As(err, &shorter) {
		return CheckLine{toneBad, tr(lang, "Журнал повреждён", "The journal is damaged"),
			tr(lang, fmt.Sprintf("Из него пропали записи: было %d, стало %d. Кто-то или что-то изменило журнал.", shorter.had, shorter.has), fmt.Sprintf("Records are missing from it: it had %d and has %d. Someone or something changed the journal.", shorter.had, shorter.has)) + stays}
	}
	var broken *console.BrokenJournalError
	if errors.As(err, &broken) {
		return CheckLine{toneBad, tr(lang, "Журнал повреждён", "The journal is damaged"),
			tr(lang, fmt.Sprintf("Запись номер %d не прошла проверку. Кто-то или что-то изменило журнал.", broken.Index+1), fmt.Sprintf("Record number %d failed its check. Someone or something changed the journal.", broken.Index+1)) + stays}
	}
	if reading {
		return CheckLine{toneInfo, tr(lang, "Журнал читается", "The journal is being read"),
			tr(lang, fmt.Sprintf("Каждая запись проверяется на вашем компьютере. Проверено: %d.", checked), fmt.Sprintf("Each record is checked on your computer. Checked so far: %d.", checked))}
	}
	if errors.Is(err, errNotNoted) {
		return CheckLine{toneWarn, tr(lang, "Журнал проверен, но это не сохранено", "The journal was checked, and that was not saved"), plainError(lang, err)}
	}
	if errors.Is(err, errNotNamed) {
		return CheckLine{toneWarn, tr(lang, "Журнал не сошёлся с ответом чипа", "The journal and the chip's answer do not agree"), plainError(lang, err)}
	}
	if err != nil {
		return CheckLine{toneWarn, tr(lang, "Журнал сейчас не прочитан", "The journal could not be read just now"), plainError(lang, err)}
	}
	text := tr(lang,
		fmt.Sprintf("Проверено на вашем компьютере записей: %d. Каждая подписана и связана с предыдущей, поэтому незаметно изменить или удалить запись нельзя.", checked),
		fmt.Sprintf("Records checked on your computer: %d. Each is signed and linked to the one before, so a record cannot be changed or removed unnoticed.", checked))
	if first > 0 {
		text += tr(lang, fmt.Sprintf(" Ещё %d более старых записей хранит сервер.", first), fmt.Sprintf(" The server keeps another %d older records.", first))
	}
	return CheckLine{toneOK, tr(lang, "Журнал цел", "The journal is intact"), text}
}

func seconds(s float64) string {
	return strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.1f", s), "0"), ".")
}

func humanTime(t time.Time) string { return t.Local().Format("02.01.2006 15:04") }

// payloadOf reads an event's JSON body.
func payloadOf(e audit_event.AuditEvent) map[string]any {
	var m map[string]any
	_ = json.Unmarshal(e.Payload, &m)
	return m
}

// evidenceStaleCode is the daemon's word for a worker told to attest again
// before it is handed a job: routine, and the job goes on.
const evidenceStaleCode = "evidence_stale"

// serverLabel is a name on a list as a person reads it: a server there goes by
// "<label> (server)", which says it twice in a sentence about a server.
func serverLabel(name string) string { return strings.TrimSuffix(name, " (server)") }

func str(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

// requester turns requester_identity into a name.
func requester(lang, id string) string {
	if name, ok := strings.CutPrefix(id, "person:"); ok {
		return name
	}
	return tr(lang, "Автоматическая система", "An automatic system")
}

// lastRestore finds the newest finished restore in the journal: from the
// request to the decision, or to the refusal. The records of others that ran
// beside it stand among its own: a comparison names the session it was in, and
// not the request. One whose comparison is older than what was read is not
// known; of one whose request is, it is not known how long it took.
func lastRestore(events []audit_event.AuditEvent) *RestoreLine {
	for i := len(events) - 1; i >= 0; i-- {
		e := events[i]
		if e.Kind != audit_event.KindReleaseDecided && e.Kind != audit_event.KindIncidentTerminated && !isRefusal(e) {
			continue
		}
		line := &RestoreLine{At: e.OccurredAt}
		for j := i; j >= 0; j-- {
			p := events[j]
			if p.Kind == audit_event.KindRequestReceived && p.RequestID == e.RequestID {
				line.Seconds = e.OccurredAt.Sub(p.OccurredAt).Seconds()
				break
			}
			if isRefusal(p) && p.RequestID == e.RequestID && str(payloadOf(p), "reason") == trust.ReasonOperatorStop {
				line.Stopped = true
			}
			if p.Kind == audit_event.KindValidationDimension && p.SessionID == e.SessionID {
				d, _ := payloadOf(p)["detail"].(map[string]any)
				if level, ok := d["level"].(string); ok {
					fixtures, _ := d["fixtures"].(float64)
					line.Level, line.Matched = level, int(fixtures)
				}
			}
		}
		if e.Kind == audit_event.KindReleaseDecided {
			released, _ := payloadOf(e)["release"].(bool)
			if released && line.Level == "" {
				return nil
			}
			line.OK = released && (line.Level == "EXACT" || line.Level == "EQUIVALENT")
		}
		return line
	}
	return nil
}

// isRefusal is a refusal of a job: one with a request behind it. A peer refused
// at its handshake is no restore that failed.
func isRefusal(e audit_event.AuditEvent) bool {
	return e.RequestID != "" && e.Kind == audit_event.KindTrustEvaluated && str(payloadOf(e), "outcome") == "deny"
}

// describe turns one record into a line a person reads. Minor lines are the
// steps inside a restore: shown only when a person asks for everything.
func describe(e audit_event.AuditEvent, idx int, lang string) (JournalLine, bool) {
	p := payloadOf(e)
	l := JournalLine{Index: idx, At: e.OccurredAt, Tone: toneInfo, Request: string(e.RequestID)}
	switch e.Kind {
	case audit_event.KindRequestReceived:
		who := requester(lang, str(p, "requester_identity"))
		l.Text = tr(lang, who+": запущена проверка возврата модели", who+": a check of bringing the model back was started")
	case audit_event.KindTrustEvaluated:
		if str(p, "outcome") == "allow" {
			l.Tone, l.Minor = toneOK, true
			l.Text = tr(lang, "Рабочий сервер доказал чипом, что он настоящий", "The worker server proved with its chip that it is genuine")
			break
		}
		if str(p, "code") == evidenceStaleCode {
			l.Tone, l.Minor = toneInfo, true
			l.Text = tr(lang, "Рабочий сервер подтверждает себя заново: прошлое подтверждение устарело", "The worker server is proving itself again: its last proof grew old")
			break
		}
		l.Tone = toneBad
		switch str(p, "reason") {
		case trust.ReasonOperatorStop:
			l.Text = stoppedText(lang)
		case trust.ReasonMeasurementRevoked:
			l.Text = revokedText(lang)
		default:
			l.Text = tr(lang, "Рабочему серверу отказано: он не подтвердил себя", "The worker server was refused: it did not prove itself")
		}
	case audit_event.KindSessionIssued:
		l.Minor, l.Text = true, tr(lang, "Открыт защищённый сеанс с рабочим сервером", "A protected session with the worker server was opened")
	case audit_event.KindDisclosureAuthorized:
		l.Minor, l.Text = true, tr(lang, "Рабочему серверу передана часть модели", "A part of the model was passed to the worker server")
	case audit_event.KindManifestIssued:
		l.Minor, l.Text = true, tr(lang, "Рабочий сервер получил задание", "The worker server received its task")
	case audit_event.KindCandidateReceived:
		l.Minor, l.Text = true, tr(lang, "Рабочий сервер вернул результат на сравнение", "The worker server returned its result for comparison")
	case audit_event.KindValidationStarted:
		l.Minor, l.Text = true, tr(lang, "Началось сравнение с оригиналом", "Comparison with the original began")
	case audit_event.KindValidationDimension:
		d, _ := p["detail"].(map[string]any)
		level, _ := d["level"].(string)
		fixtures, _ := d["fixtures"].(float64)
		switch level {
		case "EXACT":
			l.Tone = toneOK
			l.Text = tr(lang, fmt.Sprintf("Модель вернулась точно такой же: %d контрольных ответов из %d совпали до последнего бита", int(fixtures), int(fixtures)), fmt.Sprintf("The model came back exactly the same: %d of %d control answers matched to the last bit", int(fixtures), int(fixtures)))
		case "EQUIVALENT":
			l.Tone = toneOK
			l.Text = tr(lang, fmt.Sprintf("Модель вернулась в пределах допуска: %d контрольных ответов", int(fixtures)), fmt.Sprintf("The model came back within tolerance: %d control answers", int(fixtures)))
		case "FAIL", "ERROR":
			l.Tone = toneBad
			l.Text = tr(lang, "Модель НЕ совпала с оригиналом", "The model did NOT match the original")
		default:
			l.Minor, l.Text = true, tr(lang, "Проверено ещё одно условие возврата", "One more condition of the return was checked")
		}
	case audit_event.KindValidationFinding:
		l.Tone, l.Text = toneWarn, tr(lang, "При сравнении найдено отличие", "The comparison found a difference")
	case audit_event.KindValidationCompleted:
		l.Minor, l.Text = true, tr(lang, "Сравнение завершено", "The comparison finished")
	case audit_event.KindReleaseDecided:
		if rel, _ := p["release"].(bool); rel {
			l.Tone, l.Text = toneOK, tr(lang, "Решение записано: модель принята", "Decision recorded: the model is accepted")
		} else {
			l.Tone, l.Text = toneBad, tr(lang, "Решение записано: модель не принята", "Decision recorded: the model is not accepted")
			// A refusal at the door has its own line already.
			l.Minor = strings.Contains(str(p, "reason"), "trust")
		}
	case audit_event.KindSessionInvalidated:
		l.Minor, l.Text = true, tr(lang, "Защищённый сеанс закрыт", "The protected session was closed")
	case audit_event.KindIncidentDetected:
		l.Tone, l.Text = toneBad, tr(lang, "Обнаружена опасность, сервер прервал работу", "A danger was detected and the server broke off the work")
	case audit_event.KindIncidentTerminated:
		l.Tone, l.Text = toneBad, tr(lang, "Работа прервана из-за опасности", "The work was ended because of a danger")
	case audit_event.KindKeyReleaseAuthorized:
		l.Tone, l.Text = toneOK, tr(lang, "Ключ от модели выдан другому подтверждённому серверу", "The key to the model was given to another proved server")
	case audit_event.KindKeyReleaseDenied:
		l.Tone, l.Text = toneBad, tr(lang, "В выдаче ключа от модели отказано", "Giving out the key to the model was refused")
	case audit_event.KindCrossCloudRestoreCompleted:
		l.Tone, l.Text = toneOK, tr(lang, "Модель восстановлена на другом сервере", "The model was restored on another server")
	case audit_event.KindFailoverDecided:
		l.Tone, l.Text = toneWarn, tr(lang, "Принято решение о переносе на резервный сервер", "A decision about moving to the backup server was taken")
	case audit_event.KindAuditSegmentClosed:
		l.Minor, l.Text = true, tr(lang, "Журнал: заполненный том ушёл в архив", "Journal: a full volume went to the archive")
	case audit_event.KindConsoleAction:
		who := serverLabel(str(p, "person"))
		// A server's place on a list for one move is a step of that move.
		l.Minor = console.Role(str(p, "role")) == console.RolePeer
		switch str(p, "action") {
		case console.ActionPersonJoined:
			l.Tone = toneOK
			l.Text = tr(lang, who+" получает доступ: "+roleText(lang, console.Role(str(p, "role"))), who+" gets access: "+roleText(lang, console.Role(str(p, "role"))))
		case console.ActionPersonRemoved:
			l.Tone = toneWarn
			l.Text = tr(lang, "Доступ закрыт: "+serverLabel(str(p, "subject"))+". Кто закрыл: "+who, "Access closed: "+serverLabel(str(p, "subject"))+". Closed by: "+who)
		case console.ActionInviteMade:
			l.Text = tr(lang, "Создан пропуск для: "+serverLabel(str(p, "subject"))+". Кто создал: "+who, "A pass was made for: "+serverLabel(str(p, "subject"))+". Made by: "+who)
		case console.ActionStopReady:
			l.Tone = toneOK
			l.Text = tr(lang, "Аварийная остановка готова. Кнопка у: "+who, "The emergency stop is ready. The button belongs to: "+who)
		case console.ActionStopSet:
			l.Tone = toneBad
			l.Text = tr(lang, "АВАРИЙНАЯ ОСТАНОВКА ВКЛЮЧЕНА. Кто: "+who, "THE EMERGENCY STOP WAS SWITCHED ON. By: "+who)
			if r := str(p, "reason"); r != "" {
				l.Text += tr(lang, ". Причина: "+r, ". Reason: "+r)
			}
		case console.ActionStopLifted:
			l.Tone = toneOK
			l.Text = tr(lang, "Аварийная остановка снята. Кто: "+who, "The emergency stop was lifted. By: "+who)
		case console.ActionMoveOrdered:
			l.Tone = toneWarn
			l.Text = tr(lang, "Приказ о переносе модели на сервер: "+str(p, "subject")+". Кто подписал: "+who, "An order to move the model to the server: "+str(p, "subject")+". Signed by: "+who)
		case console.ActionModelReleased:
			l.Tone = toneOK
			l.Text = tr(lang, "Новый сервер доказал чипом, что настоящий. Ключ от модели зашифрован так, что откроется только на нём: "+str(p, "subject"), "The new server proved with its chip that it is genuine. The model's key was locked so that it opens only there: "+str(p, "subject"))
		case console.ActionModelSent:
			l.Tone = toneOK
			l.Text = tr(lang, "Модель передана на сервер: "+str(p, "subject"), "The model was handed to the server: "+str(p, "subject"))
		case console.ActionModelReceived:
			l.Tone = toneOK
			l.Minor = strings.HasSuffix(str(p, "bundle"), ".escrow")
			l.Text = tr(lang, "Получена модель от сервера: "+who, "A model arrived from the server: "+who)
			if l.Minor {
				l.Text = tr(lang, "Получен ключ от модели, закрытый для этого сервера", "The model's key arrived, locked for this server")
			}
		default:
			return l, false
		}
	default:
		l.Minor, l.Text = true, tr(lang, "Служебная запись", "A service record")
	}
	return l, true
}

// checkSteps is how many steps a restore check has on the page, and moveSteps
// how many a move: the model is handed over, and then checked where it is.
const (
	checkSteps = 5
	moveSteps  = 1 + checkSteps
)

// stageText says what a restore check is doing now, and how far along it is.
func stageText(lang string, j console.JobSummary) (string, int) {
	if j.Status == "queued" {
		return tr(lang, "Проверка ждёт рабочего сервера", "The check is waiting for a worker server"), 1
	}
	switch j.State {
	case "unstarted", "request", "trust":
		return tr(lang, "Рабочий сервер доказывает чипом, что он настоящий", "The worker server is proving with its chip that it is genuine"), 1
	case "session", "disclosure":
		return tr(lang, "Модель передаётся рабочему серверу частями", "The model is being passed to the worker server in parts"), 2
	case "external_compute", "return":
		return tr(lang, "Модель восстанавливается на рабочем сервере", "The model is being restored on the worker server"), 3
	case "validation":
		return tr(lang, "Ответы модели сравниваются с оригиналом", "The model's answers are being compared with the original"), 4
	default:
		return tr(lang, "Решение записывается в журнал", "The decision is being written to the journal"), checkSteps
	}
}

// trialLine is how a test of bringing the model back goes, or how it ended: nil
// where none was begun.
func trialLine(lang string, m *modelTrial) *TrialLine {
	if m == nil {
		return nil
	}
	out := &TrialLine{Step: 1, Steps: checkSteps, Over: m.over}
	if m.check != nil {
		out.Stage, out.Step = stageText(lang, *m.check)
		out.Fixtures = m.check.Fixtures
		if m.check.CompletedAt != nil {
			out.Seconds = m.check.CompletedAt.Sub(m.check.SubmittedAt).Seconds()
		}
	}
	if !m.over {
		return out
	}
	out.At = m.at.UTC().Format(time.RFC3339)
	switch {
	case m.failed != nil:
		out.Failed = plainError(lang, m.failed)
	case m.check.Status == "succeeded":
		out.Done = cameBack(lang, *m.check)
	default:
		out.Failed = refusalText(lang, *m.check)
	}
	return out
}

// cameBack says that a restore check succeeded.
func cameBack(lang string, j console.JobSummary) string {
	if j.GateLevel == "EQUIVALENT" {
		return tr(lang, "Модель вернулась в пределах допуска", "The model came back within tolerance")
	}
	return tr(lang, "Модель вернулась точно такой же", "The model came back exactly the same")
}

func stoppedText(lang string) string {
	return tr(lang, "Отказано: включена аварийная остановка", "Refused: the emergency stop is on")
}

func revokedText(lang string) string {
	return tr(lang, "Отказано: тот, у кого кнопка остановки, отозвал доверие к рабочему серверу", "Refused: whoever holds the emergency stop has withdrawn the trust in the worker server")
}

// refusalText says why a restore check failed.
func refusalText(lang string, j console.JobSummary) string {
	switch {
	case j.ErrorCode == trust.CodeStopListUnavailable:
		return tr(lang, "Отказано: сервер не может прочитать аварийную остановку", "Refused: the server cannot read the emergency stop")
	case strings.Contains(j.ErrorMessage, "measurement revoked by the operator"):
		return revokedText(lang)
	case j.ErrorCode == trust.ReasonOperatorStop, strings.Contains(j.ErrorMessage, "operator stop in force"):
		return stoppedText(lang)
	}
	return tr(lang, "Модель не вернулась. Подробности в журнале.", "The model did not come back. See the journal.")
}

// stopText says how a stop goes that this person ordered at a server, or its
// lifting, and how it ended where they have to know of it.
func stopText(lang, at string, o *stopOrder) (title, text string) {
	say := func(stop, lift [2]string) string {
		if o.Stop {
			return tr(lang, stop[0], stop[1])
		}
		return tr(lang, lift[0], lift[1])
	}
	text = o.Why.in(lang)
	switch {
	case !o.over:
		title = say([2]string{"Остановка включается", "Switching the stop on"}, [2]string{"Остановка снимается", "Lifting the stop"})
		if o.silent {
			text = tr(lang, "Сервер пока не отвечает. Приказ отправляется ему снова и снова, пока он не ответит.", "The server does not answer yet. The order goes out to it again and again until it answers.")
		}
	case o.Ended == endedNotKept:
		title = say([2]string{"Остановка включена, но сервер её не сохранил", "The stop is on, and the server has not saved it"},
			[2]string{"Остановка снята, но сервер этого не сохранил", "The stop is lifted, and the server has not saved that"})
	case o.Ended == endedUnknown:
		title = say([2]string{"Сервер не ответил на остановку", "The server did not answer the stop"}, [2]string{"Сервер не ответил на снятие остановки", "The server did not answer the lifting of the stop"})
		text += say([2]string{" Остановлен ли он, покажет проверка. Если нет, нажмите ещё раз.", " The check shows whether it is stopped. If it is not, press again."},
			[2]string{" Снята ли остановка, покажет проверка. Если нет, нажмите ещё раз.", " The check shows whether the stop is lifted. If it is not, press again."})
	default:
		title = say([2]string{"Остановка НЕ включена", "The stop was NOT switched on"}, [2]string{"Остановка НЕ снята", "The stop was NOT lifted"})
	}
	return title + ": " + at, text
}

// moveText says how a move goes from the server of that name, or how it ended.
// stopped says that the server it left is stopped by now.
func moveText(lang, from string, m *modelMove, stopped bool) (title, text string, step int) {
	step = moveSteps
	untried := tr(lang, "Модель на новом сервере, но не проверена там", "The model is on the new server, and was not checked there")
	switch {
	case !m.Over:
		title = tr(lang, "Модель переносится", "The model is moving")
		switch {
		case !m.Arrived:
			text, step = tr(lang, "Модель передаётся на новый сервер", "The model is being handed to the new server"), 1
		case m.Check == nil:
			text, step = tr(lang, "Модель на новом сервере, начинается проверка", "The model is on the new server, and its check begins"), 2
		default:
			text, step = stageText(lang, *m.Check)
			step++
		}
	case m.Lost && !m.Arrived:
		title = tr(lang, "Перенос оборван", "The move was cut off")
		text = tr(lang, "Программа закрылась раньше, чем он закончился. Дошла ли модель, видно в журнале нового сервера. Старый работает как прежде.", "The program ended before the move was over. The new server's journal shows whether the model arrived. The old one works as before.")
	case m.Lost:
		title = untried
		text = tr(lang, "Программа закрылась раньше, чем закончилась проверка. Откройте новый сервер и проверьте возврат модели.", "The program ended before the check was over. Open the new server and test bringing the model back.")
	case m.Failed != nil:
		if title, text = untried, m.Failed.in(lang); !m.Arrived {
			title = tr(lang, "Перенос не закончился", "The move did not finish")
		}
	case !m.proved():
		title = tr(lang, "Модель передана, но не вернулась на новом сервере", "The model was handed over, and did not come back on the new server")
		text = refusalText(lang, *m.Check)
	case stopped:
		title = tr(lang, "Модель перенесена", "The model has moved")
		text = cameBack(lang, *m.Check) + tr(lang, ". Старый сервер остановлен. Остался один шаг: ИТ-отдел переключает клиентов.", ". The old server is stopped. One step remains: your IT department switches the clients.")
	default:
		title = tr(lang, "Модель перенесена", "The model has moved")
		text = cameBack(lang, *m.Check) + tr(lang, ". Осталось два шага: ИТ-отдел переключает клиентов, а вы останавливаете выдачу на старом сервере.", ". Two steps remain: your IT department switches the clients, and you stop release at the old server.")
	}
	if m.Over && m.NotRecorded {
		text += tr(lang, " Старый сервер не смог записать в свой журнал, что модель дошла. Сообщите в ИТ-отдел.", " The old server could not write to its journal that the model arrived. Tell your IT department.")
	}
	return title + ": " + from + " → " + m.ToLabel, text, step
}

// unopenedText says that a server, or the fleet, could not be opened when the
// program began.
func unopenedText(lang string, u unopened) (title, text string) {
	unread := tr(lang, "Этот компьютер не может прочитать файл "+u.file+", или файл не подходит этой программе.", "This computer cannot read the file "+u.file+", or the file does not suit this program.")
	if u.fleet {
		return tr(lang, "Флот не открылся", "The fleet was not opened"), unread + tr(lang, " Откройте пропуск флота ещё раз.", " Open the fleet's pass again.")
	}
	title = tr(lang, "Один из серверов не открылся", "One of the servers was not opened")
	if u.label != "" {
		title = tr(lang, "Сервер не открылся: ", "A server was not opened: ") + u.label
	}
	return title, unread + tr(lang, " Откройте пропуск на этот сервер ещё раз.", " Open the pass for this server again.")
}

// tellIT ends what only the IT department can mend.
func tellIT(lang string) string {
	return tr(lang, " Сообщите в ИТ-отдел.", " Tell your IT department.")
}

// refusedText is what a server's refusal says, by its code: empty for a code
// that has no words here.
func refusedText(lang string, e *apiError) string {
	switch e.Code {
	case "not_listed":
		if e.Status == http.StatusNotFound {
			return tr(lang, "Этого человека уже нет в списке.", "This person is not on the list any more.")
		}
		return tr(lang, "У вас больше нет доступа к этому серверу. Обратитесь к владельцу.", "You no longer have access to this server. Ask its owner.")
	case "role_refused":
		return tr(lang, "Ваш доступ этого не позволяет.", "Your access does not allow this.")
	case "invite_unknown":
		return tr(lang, "Этот пропуск уже использован или не существует. Попросите новый.", "This pass was already used or does not exist. Ask for a new one.")
	case "invite_expired":
		return tr(lang, "Срок этого пропуска истёк. Попросите новый.", "This pass has expired. Ask for a new one.")
	case "invite_unreadable":
		return tr(lang, "Сервер не смог прочитать этот пропуск у себя. Попросите новый.", "The server could not read this pass on its side. Ask for a new one.")
	case "invite_not_consumed":
		return tr(lang, "Сервер не смог погасить пропуск на своём диске, поэтому не впустил.", "The server could not use the pass up on its disk, so it let nobody in.") + tellIT(lang)
	case "invite_invalid":
		return tr(lang, "Такое имя не подходит: нужно от 1 до 64 букв, цифр и пробелов, и первой буква или цифра.", "This name does not do: it takes 1 to 64 letters, digits and spaces, a letter or a digit first.")
	case "invite_not_made":
		return tr(lang, "Сервер не смог записать новый пропуск на свой диск.", "The server could not write the new pass to its disk.") + tellIT(lang)
	case "key_required":
		return tr(lang, "Сервер не принял ключ этой программы.", "The server did not accept this program's key.") + tellIT(lang)
	case "people_not_written":
		return tr(lang, "Сервер не смог записать список людей на свой диск, поэтому доступ не изменился.", "The server could not write the list of people to its disk, so nobody's access has changed.") + tellIT(lang)
	case "holder_not_removed":
		return tr(lang, "У этого человека кнопка остановки, закрыть ему доступ нельзя.", "This person holds the emergency stop, and their access cannot be closed.")
	case "no_genome":
		return tr(lang, "На сервере ещё нет запечатанной модели.", "There is no sealed model on the server yet.")
	case "job_not_found":
		return tr(lang, "Сервер не помнит этой проверки. Чем она кончилась, видно в журнале.", "The server does not remember this check. The journal shows how it ended.")
	case "job_unreadable":
		return tr(lang, "Сервер не может сказать, как идёт проверка.", "The server cannot say how the check goes.") + tellIT(lang)
	case "genome_not_found", "genome_invalid", "genome_key_invalid":
		return tr(lang, "Сервер не смог открыть запечатанную модель, которую нужно проверить.", "The server could not open the sealed model that was to be checked.") + tellIT(lang)
	case "genome_too_large":
		return tr(lang, "Запечатанная модель больше, чем может передать этот сервер.", "The sealed model is larger than this server can pass on.") + tellIT(lang)
	case "queue_full":
		return tr(lang, "У сервера слишком много заданий в очереди. Повторите позже.", "The server has too many jobs waiting. Try again later.")
	case "journal_unread":
		return tr(lang, "Сервер не смог прочитать свой журнал.", "The server could not read its journal.") + tellIT(lang)
	case "state_unreadable":
		return tr(lang, "Сервер не смог сказать, что на нём есть.", "The server could not say what is on it.") + tellIT(lang)
	case "chip_unavailable":
		return tr(lang, "Чип сервера не ответил.", "The server's chip did not answer.") + tellIT(lang)
	case "audit_unavailable":
		return tr(lang, "Сервер не смог сделать запись в журнал, поэтому не сделал того, о чём его просили.", "The server could not write to its journal, so it did not do what it was asked.") + tellIT(lang)
	case "decode_body", "from_invalid", "nonce_invalid", "target_unreadable":
		return tr(lang, "Сервер не понял запроса. Возможно, на нём другая версия программы.", "The server did not understand the request. It may run another version of the program.") + tellIT(lang)

	case "stop_not_held":
		return tr(lang, "Аварийной остановки на этом сервере пока ни у кого нет.", "Nobody holds the emergency stop of this server yet.")
	case "not_the_holder", "list_refused":
		return tr(lang, "Сервер не принял подпись: кнопка остановки не у вас.", "The server did not accept the signature: the stop button is not yours.")
	case "stop_key_unreadable":
		return tr(lang, "Сервер не может прочитать, у кого кнопка остановки, и до тех пор ничего не выдаёт.", "The server cannot read who holds the emergency stop, and gives nothing out until it can.") + tellIT(lang)
	case "stop_key_not_written":
		return tr(lang, "Сервер не смог записать на свой диск, у кого кнопка остановки.", "The server could not write to its disk who holds the emergency stop.") + tellIT(lang)
	case "list_old":
		return tr(lang, "На сервере уже действует более новое решение. Как остановка стоит сейчас, видно на этой странице.", "A newer decision is already in force on the server. This page shows how the stop stands now.")
	case "list_unreadable":
		return tr(lang, "Сервер не может прочитать действующее решение об остановке и до тех пор ничего не выдаёт.", "The server cannot read the stop decision in force, and gives nothing out until it can.") + tellIT(lang)
	case "list_not_written":
		return tr(lang, "Решение действует, но не записалось на диск сервера.", "The decision is in force, but the server could not write it to its disk.") + tellIT(lang)
	case "stop_not_kept":
		return tr(lang, "Остановка действует, но эта машина нигде не смогла её записать и может забыть о ней, когда запустится заново.", "The stop is in force, but this machine could write it down nowhere, and may forget it when it starts again.") + tellIT(lang)
	case "fleet_untold":
		return tr(lang, "Эта машина не может сейчас рассказать о флоте.", "This machine cannot tell of the fleet now.")

	case "order_refused":
		return tr(lang, "Сервер не принял приказ: он подписан не тем, у кого кнопка остановки, или устарел.", "The server did not accept the order: it is not signed by the holder of the emergency stop, or it is out of date.")
	case "order_used":
		return tr(lang, "Этот приказ уже выполнен.", "This order was already carried out.")
	case "order_too_early":
		return tr(lang, "Сервер только что запустился и ещё не принимает приказов о переносе. Повторите через несколько минут.", "The server has just started and takes no orders to move a model yet. Try again in a few minutes.")
	case "move_under_way":
		return tr(lang, "Этот сервер уже переносит модель. Повторите, когда перенос закончится.", "This server is moving a model already. Try again when that is done.")
	case "stopped":
		return tr(lang, "На старом сервере включена аварийная остановка, или он не может её прочитать. Ключ от модели остался на нём.", "The emergency stop is on at the old server, or it cannot read it. The model's key has stayed there.")
	case "key_unavailable":
		return tr(lang, "Сервер не смог открыть ключ от своей модели. Ничего не передано.", "The server could not open the key to its own model. Nothing was handed over.") + tellIT(lang)
	case "key_on_its_way":
		return tr(lang, "Связь прервалась, когда ключ от модели уже передавался: он мог дойти до нового сервера. Если модель нужно остановить, остановите оба сервера.", "The connection broke while the model's key was on its way: it may have reached the new server. If the model has to be stopped, stop both servers.")
	case "move_failed":
		return tr(lang, "Модель не дошла до нового сервера. Старый работает как прежде.", "The model did not reach the new server. The old one works as before.")
	case "target_stopped":
		return tr(lang, "На новом сервере включена аварийная остановка, или он не может её прочитать. Сначала снимите её там.", "The emergency stop is on at the new server, or it cannot read it. Lift it there first.")
	case "target_unproven":
		return tr(lang, "Новый сервер не доказал старому, что он настоящий. Ничего не передано.", "The new server did not prove to the old one that it is genuine. Nothing was handed over.")
	case "target_unverified":
		return tr(lang, "Старый сервер не смог проверить чип нового: служба изготовителя чипа ему не ответила. Ничего не передано.", "The old server could not check the new one's chip: the service of the chip's maker did not answer it. Nothing was handed over.") + tellIT(lang)
	case "target_revoked":
		return tr(lang, "Действующее решение об остановке отзывает доверие к новому серверу. Ключ от модели остался на старом.", "The stop decision in force withdraws the trust in the new server. The model's key has stayed on the old one.")
	case "target_refused":
		return tr(lang, "Новый сервер не впустил старый. Ничего не передано. Проверьте, что они видят друг друга по сети.", "The new server did not let the old one in. Nothing was handed over. Check that they can reach each other over the network.")
	case "target_no_key", "no_genomes_here":
		return tr(lang, "Новый сервер не готов принимать модели.", "The new server is not ready to receive models.") + tellIT(lang)
	case "already_here":
		return tr(lang, "Такая модель уже есть на новом сервере.", "This model is already on the new server.")
	case "target_is_source":
		return tr(lang, "Это тот же самый сервер.", "This is the same server.")
	}
	return ""
}

// plainError says what went wrong in words a person can act on.
func plainError(lang string, err error) string {
	var at *ofServer
	if errors.As(err, &at) {
		return at.label + ": " + plainError(lang, at.err)
	}
	var refused *apiError
	if errors.As(err, &refused) && !errors.Is(err, errMoveUnrecorded) {
		if text := refusedText(lang, refused); text != "" {
			return text
		}
		return tr(lang, "Сервер отказал: ", "The server refused: ") + refused.Message
	}
	var (
		file    *fs.PathError
		renamed *os.LinkError
	)
	switch {
	case errors.Is(err, console.ErrNotAPass):
		return tr(lang, "Это не файл-пропуск. Выберите файл, который прислал ИТ-отдел: его имя заканчивается на .vgpass.", "This is not a pass file. Choose the file your IT department sent: its name ends in .vgpass.")
	case errors.Is(err, errUnfit):
		return tr(lang, "Этот пропуск не подходит этой версии программы.", "This pass does not suit this version of the program.") + tellIT(lang)
	case errors.Is(err, errStopsUnread):
		return tr(lang, "Этот компьютер не может прочитать решения об остановке флота, которые на нём хранятся: файл fleet-stops.json в папке программы.", "This computer cannot read the decisions on the fleet's stop that it keeps: the file fleet-stops.json in the program's folder.") + tellIT(lang)
	case errors.Is(err, errNotKept):
		return tr(lang, "Сервер вас впустил, но этот компьютер не смог это сохранить: возможно, на его диске нет места. Освободите место и откройте этот же пропуск ещё раз.", "The server let you in, but this computer could not save that: its disk may be full. Free some space and open the same pass again.")
	case errors.Is(err, errAnotherFleet):
		return tr(lang, "Это пропуск другого флота, а эта программа показывает один. Чтобы видеть и второй, запустите её с отдельной папкой: vgconsole --data-dir ПАПКА.", "This pass is for another fleet, and this program shows one. To watch both, start it with a folder of its own: vgconsole --data-dir FOLDER.")
	case errors.Is(err, errOlderPass):
		return tr(lang, "Этот пропуск старше того, что у вас уже есть.", "This pass is older than the one you have.")
	case errors.Is(err, errNotOperator):
		return tr(lang, "Останавливать и запускать флот может только его оператор.", "Only the operator of the fleet can stop it, or resume it.")
	case errors.Is(err, errTooFewToLift):
		return tr(lang, "Сейчас отвечает слишком мало хранителей, чтобы снять остановку. Попробуйте, когда они ответят.", "Too few custodians answer now to resume. Try again when they do.")
	case errors.Is(err, errNoFleet):
		return tr(lang, "Сначала откройте пропуск флота.", "Open the pass of a fleet first.")
	case errors.Is(err, errNoServer):
		return tr(lang, "На этот сервер у вас нет пропуска.", "You have no pass for this server.")
	case errors.Is(err, errSameServer):
		return tr(lang, "Это тот же самый сервер.", "This is the same server.")
	case errors.Is(err, errAsked):
		return tr(lang, "Эта страница из другой версии программы. Закройте её и откройте программу снова.", "This page is of another version of the program. Close it and open the program again.")
	case errors.Is(err, errMoveUnheard):
		return tr(lang, "Связь со старым сервером прервалась во время переноса. Дошла ли модель, видно в журнале нового сервера.", "The connection to the old server broke during the move. The new server's journal shows whether the model arrived.")
	case errors.Is(err, errMoveUnrecorded):
		return tr(lang, "Старый сервер не смог сделать запись о переносе в свой журнал. Дошла ли модель, видно в журнале нового сервера.", "The old server could not write to its journal about the move. The new server's journal shows whether the model arrived.") + tellIT(lang)
	case errors.Is(err, errNoWorker):
		return tr(lang, "Модель на нём, но за полчаса ни один рабочий сервер не взялся её проверить.", "The model is there, but in half an hour no worker server has taken it to check.") + tellIT(lang)
	case errors.Is(err, errNotHolder):
		return tr(lang, "Кнопка остановки этого сервера не у вас.", "The emergency stop of this server is not yours.")
	case errors.Is(err, errStopChanged):
		return tr(lang, "Пока вы решали, на сервере вступило в силу другое решение. Посмотрите на него и нажмите ещё раз.", "While you were deciding, another decision came into force on the server. Look at it and press again.")
	case errors.Is(err, errOldStands):
		return tr(lang, "Сервер не смог записать новое решение на свой диск и действует по прежнему.", "The server could not write the new decision to its disk, and goes by the one before it.") + tellIT(lang)
	case errors.Is(err, errUnsaid):
		return tr(lang, "Он не смог записать решение на свой диск и не сказал, действует ли по нему.", "It could not write the decision to its disk, and has not said whether it goes by it.") + tellIT(lang)
	case errors.Is(err, errNoList):
		return tr(lang, "Сервер не показал действующего решения об остановке, подписанного вами, поэтому новое не подписано.", "The server did not show a stop decision in force that you signed, so no new one was signed.") + tellIT(lang)
	case errors.Is(err, errOtherName):
		return tr(lang, "Сервер просит подписать решение не своим именем. Ничего не подписано.", "The server asks you to sign under a name that is not its own. Nothing was signed.") + tellIT(lang)
	case errors.Is(err, errTooMany):
		return tr(lang, "Программа уже ждёт ответа серверов на три других действия. Повторите, когда они ответят.", "The program is waiting for servers to answer three other actions already. Try again when they have.")
	case errors.Is(err, errEnding):
		return tr(lang, "Программа закрывается. Откройте её снова.", "The program is closing. Open it again.")
	case errors.Is(err, errNotNoted):
		return tr(lang, "Записи журнала целы. Но этот компьютер не смог прочитать или сохранить, докуда они проверены: возможно, на его диске нет места.", "The journal's records are whole. But this computer could not read or save how far they were checked: its disk may be full.")
	case errors.Is(err, errSegmentClosed):
		return tr(lang, "Сервер не дал записей, которые сам назвал.", "The server did not give the records that it named itself.")
	case errors.Is(err, errNotNamed):
		return tr(lang, "Последняя запись журнала не та, которую назвал чип сервера. У сервера прежней версии так бывает, когда в эту минуту появилась новая запись. Если это повторяется, сообщите в ИТ-отдел.", "The journal's last record is not the one that the server's chip named. With a server of an earlier version that happens when a new record comes in at that very moment. If it goes on, tell your IT department.")
	case errors.Is(err, tee.ErrUnreachable):
		return tr(lang, "Не отвечает служба изготовителя чипа, поэтому проверить сервер сейчас нельзя.", "The service of the chip's maker does not answer, so the server cannot be checked now.") + tellIT(lang)
	case errors.As(err, &file), errors.As(err, &renamed):
		return tr(lang, "Этот компьютер не смог записать файл программы, поэтому ничего не изменилось.", "This computer could not write the program's file, so nothing was changed.")
	}
	var shorter *shorterJournal
	if errors.As(err, &shorter) {
		return tr(lang, "Из журнала сервера пропали записи.", "Records are missing from the server's journal.")
	}
	var broken *console.BrokenJournalError
	if errors.As(err, &broken) {
		return tr(lang, fmt.Sprintf("Запись номер %d не прошла проверку.", broken.Index+1), fmt.Sprintf("Record number %d failed its check.", broken.Index+1))
	}
	msg := err.Error()
	// A request nothing answered is said to be that, whatever the socket's
	// words for it were.
	var unanswered *noAnswer
	switch {
	case strings.Contains(msg, "certificate"):
		return tr(lang, "Адрес отвечает, но это не тот сервер, что в вашем пропуске.", "The address answers, but it is not the server in your pass.")
	case errors.As(err, &unanswered), strings.Contains(msg, "timeout"), strings.Contains(msg, "deadline"), strings.Contains(msg, "refused"), strings.Contains(msg, "no route"):
		return tr(lang, "Сервер не отвечает. Проверьте интернет или сообщите в ИТ-отдел.", "The server does not answer. Check your internet connection or tell your IT department.")
	}
	return tr(lang, "Ответ сервера не прошёл проверку на вашем компьютере.", "The server's answer failed the check on your computer.")
}
