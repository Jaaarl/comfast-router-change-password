package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"wifirotate/internal/driver"
	"wifirotate/internal/store"
)

const (
	testTelegramToken  = "123456789:AAFakeTelegramBotTokenForTests_abcdef"
	testTelegramGroup  = "-1001234567890"
	testTelegramChatID = int64(-1001234567890)
)

type fakeTGSent struct {
	MessageID   int64
	ChatID      string
	Text        string
	ParseMode   string
	ReplyMarkup json.RawMessage
}

type fakeTGDelete struct {
	ChatID    string
	MessageID int64
	Text      string
}

type fakeTGAnswer struct {
	ID   string
	Text string
}

type fakeTelegramAPI struct {
	t     *testing.T
	token string
	srv   *httptest.Server

	mu             sync.Mutex
	username       string
	nextMessageID  int64
	messages       []fakeTGSent
	deletes        []fakeTGDelete
	answers        []fakeTGAnswer
	getMeCalls     int
	getUpdatesCall int
	failSendOnce   string
}

func newFakeTelegramAPI(t *testing.T) *fakeTelegramAPI {
	t.Helper()
	f := &fakeTelegramAPI{
		t:        t,
		token:    testTelegramToken,
		username: "wifi_rotator_test_bot",
	}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

func fakeTGJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func fakeTGChatID(raw json.RawMessage) string {
	var n int64
	if err := json.Unmarshal(raw, &n); err == nil {
		return strconv.FormatInt(n, 10)
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	return strings.TrimSpace(string(raw))
}

func (f *fakeTelegramAPI) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		fakeTGJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "description": "method not allowed"})
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/bot") {
		fakeTGJSON(w, http.StatusNotFound, map[string]any{"ok": false, "description": "not found"})
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/bot")
	idx := strings.LastIndexByte(rest, '/')
	if idx <= 0 {
		fakeTGJSON(w, http.StatusNotFound, map[string]any{"ok": false, "description": "not found"})
		return
	}
	gotToken, method := rest[:idx], rest[idx+1:]
	if gotToken != f.token {
		fakeTGJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error_code": 401, "description": "Unauthorized"})
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var req struct {
		ChatID          json.RawMessage `json:"chat_id"`
		Text            string          `json:"text"`
		ParseMode       string          `json:"parse_mode"`
		MessageID       int64           `json:"message_id"`
		ReplyMarkup     json.RawMessage `json:"reply_markup"`
		CallbackQueryID string          `json:"callback_query_id"`
	}
	_ = json.Unmarshal(body, &req)

	switch method {
	case "getMe":
		f.mu.Lock()
		f.getMeCalls++
		name := f.username
		f.mu.Unlock()
		fakeTGJSON(w, http.StatusOK, map[string]any{"ok": true, "result": map[string]any{
			"id": int64(123456), "is_bot": true, "first_name": "WiFi Rotator Test", "username": name,
		}})
	case "getUpdates":
		f.mu.Lock()
		f.getUpdatesCall++
		f.mu.Unlock()
		fakeTGJSON(w, http.StatusOK, map[string]any{"ok": true, "result": []any{}})
	case "sendMessage":
		chatID := fakeTGChatID(req.ChatID)
		f.mu.Lock()
		if f.failSendOnce != "" {
			desc := f.failSendOnce
			f.failSendOnce = ""
			f.mu.Unlock()
			fakeTGJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error_code": 400, "description": desc})
			return
		}
		f.nextMessageID++
		msgID := f.nextMessageID
		f.messages = append(f.messages, fakeTGSent{
			MessageID: msgID, ChatID: chatID, Text: req.Text,
			ParseMode: req.ParseMode, ReplyMarkup: append(json.RawMessage(nil), req.ReplyMarkup...),
		})
		f.mu.Unlock()
		fakeTGJSON(w, http.StatusOK, map[string]any{"ok": true, "result": map[string]any{
			"message_id": msgID, "date": time.Now().Unix(), "text": "sent",
			"chat": map[string]any{"id": chatID, "type": "private"},
		}})
	case "editMessageText":
		chatID := fakeTGChatID(req.ChatID)
		f.mu.Lock()
		found := false
		for i := range f.messages {
			if f.messages[i].MessageID == req.MessageID && f.messages[i].ChatID == chatID {
				f.messages[i].Text = req.Text
				f.messages[i].ParseMode = req.ParseMode
				f.messages[i].ReplyMarkup = append(json.RawMessage(nil), req.ReplyMarkup...)
				found = true
			}
		}
		f.mu.Unlock()
		if !found {
			fakeTGJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error_code": 400, "description": "message to edit not found"})
			return
		}
		fakeTGJSON(w, http.StatusOK, map[string]any{"ok": true, "result": map[string]any{
			"message_id": req.MessageID, "text": req.Text,
			"chat": map[string]any{"id": chatID, "type": "private"},
		}})
	case "editMessageReplyMarkup":
		chatID := fakeTGChatID(req.ChatID)
		f.mu.Lock()
		found := false
		for i := range f.messages {
			if f.messages[i].MessageID == req.MessageID && f.messages[i].ChatID == chatID {
				f.messages[i].ReplyMarkup = append(json.RawMessage(nil), req.ReplyMarkup...)
				found = true
			}
		}
		f.mu.Unlock()
		if !found {
			fakeTGJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error_code": 400, "description": "message to edit not found"})
			return
		}
		fakeTGJSON(w, http.StatusOK, map[string]any{"ok": true, "result": true})
	case "answerCallbackQuery":
		f.mu.Lock()
		f.answers = append(f.answers, fakeTGAnswer{ID: req.CallbackQueryID, Text: req.Text})
		f.mu.Unlock()
		fakeTGJSON(w, http.StatusOK, map[string]any{"ok": true, "result": true})
	case "deleteMessage":
		chatID := fakeTGChatID(req.ChatID)
		f.mu.Lock()
		text := ""
		for i := range f.messages {
			if f.messages[i].ChatID == chatID && f.messages[i].MessageID == req.MessageID {
				text = f.messages[i].Text
				f.messages = append(f.messages[:i], f.messages[i+1:]...)
				break
			}
		}
		f.deletes = append(f.deletes, fakeTGDelete{ChatID: chatID, MessageID: req.MessageID, Text: text})
		f.mu.Unlock()
		fakeTGJSON(w, http.StatusOK, map[string]any{"ok": true, "result": true})
	default:
		fakeTGJSON(w, http.StatusNotFound, map[string]any{"ok": false, "description": "unknown method"})
	}
}

func (f *fakeTelegramAPI) snapshot() []fakeTGSent {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fakeTGSent(nil), f.messages...)
}

func (f *fakeTelegramAPI) deleteSnapshot() []fakeTGDelete {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fakeTGDelete(nil), f.deletes...)
}

func (f *fakeTelegramAPI) answerSnapshot() []fakeTGAnswer {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fakeTGAnswer(nil), f.answers...)
}

func (f *fakeTelegramAPI) messageByID(chatID string, messageID int64) (fakeTGSent, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, m := range f.messages {
		if m.ChatID == chatID && m.MessageID == messageID {
			return m, true
		}
	}
	return fakeTGSent{}, false
}

func (f *fakeTelegramAPI) lastTo(chatID string) (fakeTGSent, bool) {
	msgs := f.snapshot()
	for i := len(msgs) - 1; i >= 0; i-- {
		if msgs[i].ChatID == chatID {
			return msgs[i], true
		}
	}
	return fakeTGSent{}, false
}

func (f *fakeTelegramAPI) waitFor(timeout time.Duration, what string, pred func([]fakeTGSent) bool) []fakeTGSent {
	f.t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		msgs := f.snapshot()
		if pred(msgs) {
			return msgs
		}
		if time.Now().After(deadline) {
			f.t.Fatalf("timed out waiting for %s; Telegram messages: %+v", what, msgs)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (a *testApp) saveTelegramConfig(t *testing.T, groupID string, notify bool) map[string]any {
	t.Helper()
	return a.doJSON("POST", "/api/settings/telegram", map[string]any{
		"enabled":          true,
		"bot_token":        testTelegramToken,
		"group_chat_id":    groupID,
		"notify_group":     notify,
		"allowed_user_ids": "111, 222",
	}, true, 200)
}

func (a *testApp) waitTelegramConnected(t *testing.T, tg *fakeTelegramAPI) map[string]any {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	var out map[string]any
	for {
		out = a.doJSON("GET", "/api/settings/telegram", nil, false, 200)
		st, _ := out["status"].(map[string]any)
		if st != nil && st["running"] == true && out["bot_username"] == tg.username {
			return out
		}
		if time.Now().After(deadline) {
			t.Fatalf("Telegram bot did not connect in time; last view: %+v", out)
		}
		time.Sleep(15 * time.Millisecond)
	}
}

// newTelegramTestApp starts a test app with the fake device (including an
// enabled GuestNet SSID), a fake Telegram Bot API server and the Telegram
// service running. If configure is true, valid Telegram settings are saved.
func newTelegramTestApp(t *testing.T, configure bool) (*testApp, *fakeTelegramAPI, string) {
	t.Helper()
	a := newTestApp(t)
	a.dev.mu.Lock()
	a.dev.interfaces = append(a.dev.interfaces, driver.WiFiInterface{
		ID: "wlan_guest", Radio: "radio0", Band: "2.4 GHz", SSID: "GuestNet",
		Enabled: true, Security: "psk2", IfName: "wlan0-1", Role: "ap",
		CanChangeKey: true, CurrentKey: "old-guest-key",
	})
	a.dev.mu.Unlock()
	devID := a.setupAndAddDevice()

	tg := newFakeTelegramAPI(t)
	a.app.telegram.apiBase = tg.srv.URL
	ctx, cancel := context.WithCancel(context.Background())
	a.app.Start(ctx)
	t.Cleanup(cancel)
	if configure {
		a.saveTelegramConfig(t, testTelegramGroup, true)
		a.waitTelegramConnected(t, tg)
	}
	return a, tg, devID
}

func dispatchTelegramUpdate(t *testing.T, a *testApp, tg *fakeTelegramAPI, up tgUpdate) {
	t.Helper()
	cfg := a.st.GetTelegramSettings()
	client := newTGClient(tg.srv.URL, cfg.BotToken, a.app.telegram.httpClient)
	a.app.telegram.handleUpdate(client, cfg, up)
}

func privateTGUpdate(userID, msgID int64, text string) tgUpdate {
	return tgUpdate{
		UpdateID: msgID,
		Message: &tgMessage{
			MessageID: msgID, From: &tgUser{ID: userID, FirstName: "Tester"},
			Chat: tgChat{ID: userID, Type: "private"}, Text: text,
		},
	}
}

func groupTGUpdate(chatID, userID, msgID int64, text string) tgUpdate {
	return tgUpdate{
		UpdateID: msgID,
		Message: &tgMessage{
			MessageID: msgID, From: &tgUser{ID: userID, FirstName: "Tester"},
			Chat: tgChat{ID: chatID, Type: "group", Title: "Test Group"}, Text: text,
		},
	}
}

func callbackTGUpdate(userID, msgID int64, data string) tgUpdate {
	return tgUpdate{
		UpdateID: msgID,
		CallbackQuery: &tgCallbackQuery{
			ID:   fmt.Sprintf("cb-%d-%s", msgID, data),
			From: &tgUser{ID: userID, FirstName: "Tester"},
			Message: &tgMessage{
				MessageID: msgID,
				Chat:      tgChat{ID: userID, Type: "private"},
				Text:      "prompt",
			},
			Data: data,
		},
	}
}

func decodeInlineKeyboard(t *testing.T, raw json.RawMessage) tgInlineKeyboardMarkup {
	t.Helper()
	var kb tgInlineKeyboardMarkup
	if len(raw) == 0 {
		return kb
	}
	if err := json.Unmarshal(raw, &kb); err != nil {
		t.Fatalf("invalid reply_markup in test: %v (%s)", err, raw)
	}
	return kb
}

func findCallbackData(t *testing.T, kb tgInlineKeyboardMarkup, textContains string) string {
	t.Helper()
	for _, row := range kb.InlineKeyboard {
		for _, btn := range row {
			if strings.Contains(btn.Text, textContains) {
				return btn.CallbackData
			}
		}
	}
	t.Fatalf("no inline button containing %q in %+v", textContains, kb)
	return ""
}

func requireLastContains(t *testing.T, tg *fakeTelegramAPI, chatID string, wants ...string) fakeTGSent {
	t.Helper()
	msg, ok := tg.lastTo(chatID)
	if !ok {
		t.Fatalf("no Telegram message sent to chat %s", chatID)
	}
	for _, want := range wants {
		if !strings.Contains(msg.Text, want) {
			t.Fatalf("message to chat %s missing %q:\n%s", chatID, want, msg.Text)
		}
	}
	return msg
}

func TestTelegramSettingsAPI(t *testing.T) {
	a, tg, _ := newTelegramTestApp(t, false)

	initial := a.doJSON("GET", "/api/settings/telegram", nil, false, 200)
	if initial["enabled"] != false || initial["bot_token_set"] != false {
		t.Fatalf("unexpected initial Telegram settings: %+v", initial)
	}
	if _, leaked := initial["bot_token"]; leaked {
		t.Fatalf("GET settings exposed bot_token field: %+v", initial)
	}

	// Test message requires saved token and group ID.
	a.doJSON("POST", "/api/settings/telegram/test", map[string]any{}, true, 400)

	// Validation errors.
	a.doJSON("POST", "/api/settings/telegram", map[string]any{
		"enabled": true, "bot_token": testTelegramToken, "notify_group": true, "group_chat_id": "",
	}, true, 400)
	a.doJSON("POST", "/api/settings/telegram", map[string]any{
		"enabled": true, "bot_token": "not-a-telegram-token",
	}, true, 400)
	a.doJSON("POST", "/api/settings/telegram", map[string]any{
		"enabled": true, "bot_token": testTelegramToken, "group_chat_id": "has spaces",
	}, true, 400)
	a.doJSON("POST", "/api/settings/telegram", map[string]any{
		"enabled": true, "bot_token": testTelegramToken, "group_chat_id": "123456789",
	}, true, 400)
	a.doJSON("POST", "/api/settings/telegram", map[string]any{
		"enabled": true, "bot_token": testTelegramToken, "group_chat_id": testTelegramGroup,
		"notify_group": true, "allowed_user_ids": "not-a-number",
	}, true, 400)
	// Enabling without any saved token is rejected.
	a.doJSON("POST", "/api/settings/telegram", map[string]any{
		"enabled": true, "group_chat_id": testTelegramGroup, "notify_group": false,
	}, true, 400)

	saved := a.saveTelegramConfig(t, testTelegramGroup, true)
	savedRaw, _ := json.Marshal(saved)
	if strings.Contains(string(savedRaw), testTelegramToken) {
		t.Fatalf("save response leaked token: %s", savedRaw)
	}
	if saved["bot_token_set"] != true || saved["group_chat_id"] != testTelegramGroup || saved["notify_group"] != true {
		t.Fatalf("unexpected saved settings view: %+v", saved)
	}
	if saved["allowed_user_ids"] != "111, 222" {
		t.Fatalf("allowed IDs not normalized/returned: %+v", saved)
	}

	view := a.waitTelegramConnected(t, tg)
	viewRaw, _ := json.Marshal(view)
	if strings.Contains(string(viewRaw), testTelegramToken) {
		t.Fatalf("settings response leaked token: %s", viewRaw)
	}
	if view["bot_username"] != tg.username {
		t.Fatalf("bot username mismatch: %+v", view)
	}

	// Send test message to the configured group only.
	testOut := a.doJSON("POST", "/api/settings/telegram/test", map[string]any{}, true, 200)
	if testOut["ok"] != true || testOut["bot_username"] != tg.username || testOut["group_chat_id"] != testTelegramGroup {
		t.Fatalf("unexpected test response: %+v", testOut)
	}
	testRaw, _ := json.Marshal(testOut)
	if strings.Contains(string(testRaw), testTelegramToken) {
		t.Fatalf("test response leaked token: %s", testRaw)
	}
	testMsg, ok := tg.lastTo(testTelegramGroup)
	if !ok || !strings.Contains(testMsg.Text, "test message") {
		t.Fatalf("test message not sent to configured group: %+v", tg.snapshot())
	}
	if len(tg.snapshot()) != 1 {
		t.Fatalf("test message must only go to configured group: %+v", tg.snapshot())
	}

	// API errors must not leak the token through sanitized HTTP client errors.
	tg.mu.Lock()
	tg.failSendOnce = "Bad Request: chat not found"
	tg.mu.Unlock()
	failOut := a.doJSON("POST", "/api/settings/telegram/test", map[string]any{}, true, 502)
	errText, _ := failOut["error"].(string)
	if !strings.Contains(errText, "chat not found") {
		t.Fatalf("test failure response missing Telegram error: %+v", failOut)
	}
	if strings.Contains(errText, testTelegramToken) || strings.Contains(errText, "AAFakeTelegramBotToken") {
		t.Fatalf("test failure response leaked token: %s", errText)
	}

	// Saving with a blank token keeps the existing token, and updating the
	// group ID redirects the test message to the new group.
	newGroup := "-1009998887770"
	updated := a.doJSON("POST", "/api/settings/telegram", map[string]any{
		"enabled": true, "bot_token": "", "group_chat_id": newGroup, "notify_group": true,
		"allowed_user_ids": "111",
	}, true, 200)
	if updated["bot_token_set"] != true || updated["group_chat_id"] != newGroup {
		t.Fatalf("blank-token update failed: %+v", updated)
	}
	a.doJSON("POST", "/api/settings/telegram/test", map[string]any{}, true, 200)
	if _, ok := tg.lastTo(newGroup); !ok {
		t.Fatalf("test message did not go to updated group ID: %+v", tg.snapshot())
	}
	if _, ok := tg.lastTo(testTelegramGroup); ok {
		if msgs := tg.snapshot(); len(msgs) != 2 || msgs[1].ChatID != newGroup {
			t.Fatalf("unexpected extra group messages: %+v", msgs)
		}
	}
}

func TestTelegramBotChangeFlowRequiresAppPasswordAndNotifiesGroupOnly(t *testing.T) {
	a, tg, _ := newTelegramTestApp(t, true)
	a.waitTelegramConnected(t, tg)

	// A user outside the optional allowlist cannot start a flow or use the app
	// password.
	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(999, 1, "/change"))
	requireLastContains(t, tg, "999", "not authorized")
	before := len(tg.snapshot())
	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(999, 2, "test-app-password"))
	if len(tg.snapshot()) != before {
		t.Fatalf("unauthorized user's message should be ignored: %+v", tg.snapshot())
	}

	// /id works for an allowed user.
	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(111, 3, "/id"))
	requireLastContains(t, tg, "111", "Your user ID: <code>111</code>", "Chat type: private")

	// Start /change; it must ask for the app password.
	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(111, 4, "/change"))
	authPrompt := requireLastContains(t, tg, "111", "app password")

	// Wrong app password is rejected and rate-limit count decremented.
	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(111, 5, "definitely-wrong"))
	requireLastContains(t, tg, "111", "Incorrect app password", "4 attempt(s) left")
	if jobs := a.st.ListJobs(10); len(jobs) != 0 {
		t.Fatalf("wrong app password must not create a job: %+v", jobs)
	}

	// Correct app password (raw message text) authorizes and lists SSIDs.
	const correctPasswordMsgID = int64(1005)
	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(111, correctPasswordMsgID, "test-app-password"))
	prompt := requireLastContains(t, tg, "111", "Authorized for 10 minutes", "1. <b>HomeNet</b>", "2. <b>GuestNet</b>", "Tap the SSID button below")
	if strings.Contains(prompt.Text, "Reply with number(s)") {
		t.Fatalf("prompt still tells the user to reply with numbers:\n%s", prompt.Text)
	}

	// The bot deletes the app-password message, the auth prompt after
	// authentication, and the refresh progress message after refreshing.
	if _, ok := tg.messageByID("111", authPrompt.MessageID); ok {
		t.Fatalf("app-password prompt was not deleted after successful authentication")
	}
	foundAuthPromptDelete := false
	foundRefreshDelete := false
	for _, d := range tg.deleteSnapshot() {
		if d.ChatID == "111" && d.MessageID == authPrompt.MessageID && strings.Contains(d.Text, "Please send your <b>app password</b>") {
			foundAuthPromptDelete = true
		}
		if d.ChatID == "111" && strings.Contains(d.Text, "App password accepted. Refreshing all saved devices") {
			foundRefreshDelete = true
		}
	}
	if !foundAuthPromptDelete {
		t.Fatalf("auth prompt deletion not recorded: %+v", tg.deleteSnapshot())
	}
	if !foundRefreshDelete {
		t.Fatalf("refresh progress message was not deleted after refresh: %+v", tg.deleteSnapshot())
	}

	// The bot makes a best-effort attempt to delete the app-password message.
	foundDelete := false
	for _, d := range tg.deleteSnapshot() {
		if d.ChatID == "111" && d.MessageID == correctPasswordMsgID {
			foundDelete = true
		}
	}
	if !foundDelete {
		t.Fatalf("bot did not attempt to delete the app-password message: %+v", tg.deleteSnapshot())
	}

	// Unknown slash text during an active flow is passed to the flow (this
	// also lets app/WiFi passwords start with "/").
	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(111, 601, "/not-a-command"))
	requireLastContains(t, tg, "111", "Invalid selection")

	// Choose SSID #2 only (GuestNet).
	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(111, 6, "2"))
	requireLastContains(t, tg, "111", "Selected SSID(s): <b>GuestNet</b>", "new WiFi password")

	// Invalid new password is rejected without advancing the flow.
	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(111, 7, "short"))
	requireLastContains(t, tg, "111", "8 to 63", "Send it again")

	// Valid new password is shown on the confirmation prompt and then confirmed.
	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(111, 8, "BotGuestPass1"))
	confirmMsg := requireLastContains(t, tg, "111", "Confirm password change", "Target SSID(s): GuestNet", "New password: <code>BotGuestPass1</code>", "Tap a button below to confirm or cancel")
	if strings.Contains(confirmMsg.Text, "hidden") || strings.Contains(confirmMsg.Text, "characters") {
		t.Fatalf("confirmation prompt still hides the new password: %s", confirmMsg.Text)
	}
	if strings.Contains(confirmMsg.Text, "Reply") && strings.Contains(confirmMsg.Text, "yes") {
		t.Fatalf("confirmation prompt still tells the user to reply yes:\n%s", confirmMsg.Text)
	}

	// Unrecognised confirmation does not run the job.
	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(111, 9, "maybe"))
	requireLastContains(t, tg, "111", "Tap the Yes or Cancel button below")
	if len(a.st.ListJobs(10)) != 0 {
		t.Fatal("unconfirmed request must not create a job")
	}

	// Confirm (typed yes still works) and wait for the job plus group
	// notification and private summary.
	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(111, 10, "yes"))

	tg.waitFor(4*time.Second, "group notification with new password", func(msgs []fakeTGSent) bool {
		for _, m := range msgs {
			if m.ChatID == testTelegramGroup && strings.Contains(m.Text, "BotGuestPass1") {
				return true
			}
		}
		return false
	})
	tg.waitFor(4*time.Second, "private completion summary", func(msgs []fakeTGSent) bool {
		for _, m := range msgs {
			if m.ChatID == "111" && strings.Contains(m.Text, "WiFi password change finished") {
				return true
			}
		}
		return false
	})
	foundApplyingDelete := false
	for _, d := range tg.deleteSnapshot() {
		if d.ChatID == "111" && strings.Contains(d.Text, "Applying password change") {
			foundApplyingDelete = true
		}
	}
	if !foundApplyingDelete {
		t.Fatalf("applying message was not deleted after completion: %+v", tg.deleteSnapshot())
	}
	if _, ok := tg.messageByID("111", confirmMsg.MessageID); ok {
		t.Fatalf("confirmation prompt was not deleted after confirming")
	}
	foundConfirmDelete := false
	for _, d := range tg.deleteSnapshot() {
		if d.ChatID == "111" && d.MessageID == confirmMsg.MessageID && strings.Contains(d.Text, "Confirm password change") {
			foundConfirmDelete = true
		}
	}
	if !foundConfirmDelete {
		t.Fatalf("confirmation prompt deletion not recorded: %+v", tg.deleteSnapshot())
	}

	// The new password must appear exactly once and only in the configured
	// group chat. No old/admin/uplink secrets may appear in any message.
	passwordMessages := 0
	secretNeedles := []string{"old-guest-key", "old-wifi-key", "admin-key", "uplink-secret"}
	for _, m := range tg.snapshot() {
		if m.ChatID == testTelegramGroup && strings.Contains(m.Text, "BotGuestPass1") {
			for _, want := range []string{
				"<code>BotGuestPass1</code>", "GuestNet", "Password: <code>BotGuestPass1</code>", "Selected SSIDs: GuestNet", "Success",
			} {
				if !strings.Contains(m.Text, want) {
					t.Errorf("group notification missing %q:\n%s", want, m.Text)
				}
			}
		}
		if strings.Contains(m.Text, "BotGuestPass1") {
			passwordMessages++
			if m.ChatID != testTelegramGroup {
				t.Errorf("new password leaked outside configured group (chat %s): %s", m.ChatID, m.Text)
			}
		}
		for _, needle := range secretNeedles {
			if strings.Contains(m.Text, needle) {
				t.Errorf("Telegram message leaked secret %q: %s", needle, m.Text)
			}
		}
	}
	if passwordMessages != 1 {
		t.Fatalf("expected new password in exactly one Telegram message, got %d: %+v", passwordMessages, tg.snapshot())
	}

	// Only GuestNet changed; host SSIDs, uplink key and disabled admin stayed
	// untouched. The fake driver was only asked to apply GuestNet.
	a.dev.mu.Lock()
	var guestKey, host24, host5, adminKey, uplinkKey string
	for _, iface := range a.dev.interfaces {
		switch iface.ID {
		case "wlan_guest":
			guestKey = iface.CurrentKey
		case "wlan0":
			host24 = iface.CurrentKey
		case "wlan8":
			host5 = iface.CurrentKey
		case "wlan_admin_2g":
			adminKey = iface.CurrentKey
		}
	}
	uplinkKey = a.dev.uplinkKey
	applyCalls := a.dev.applyCalls
	a.dev.mu.Unlock()
	if guestKey != "BotGuestPass1" {
		t.Fatalf("guest key = %q, want BotGuestPass1", guestKey)
	}
	if host24 != "old-wifi-key" || host5 != "old-wifi-key" || adminKey != "admin-key" || uplinkKey != "uplink-secret" {
		t.Fatalf("untouched credentials changed: host24=%q host5=%q admin=%q uplink=%q", host24, host5, adminKey, uplinkKey)
	}
	if applyCalls != 1 {
		t.Fatalf("fake device applyCalls = %d, want 1", applyCalls)
	}

	jobs := a.st.ListJobs(10)
	if len(jobs) != 1 {
		t.Fatalf("expected 1 job from Telegram command, got %d", len(jobs))
	}
	job := jobs[0]
	if job.Kind != "change" || job.Status != "success" || job.Mode != "custom" {
		t.Fatalf("unexpected job metadata: kind=%q status=%q mode=%q", job.Kind, job.Status, job.Mode)
	}
	if len(job.TargetSSIDs) != 1 || job.TargetSSIDs[0] != "GuestNet" {
		t.Fatalf("job TargetSSIDs = %v, want [GuestNet]", job.TargetSSIDs)
	}
	if len(job.Devices) != 1 || len(job.Devices[0].Changes) != 1 {
		t.Fatalf("unexpected job device changes: %+v", job.Devices)
	}
	ch := job.Devices[0].Changes[0]
	if ch.SSID != "GuestNet" || ch.NewKey != "BotGuestPass1" || ch.OldKey != "old-guest-key" {
		t.Fatalf("unexpected recorded change: %+v", ch)
	}

	// Replaying "yes" after completion must not run a second job.
	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(111, 11, "yes"))
	requireLastContains(t, tg, "111", "Send /change to start")
	if got := len(a.st.ListJobs(10)); got != 1 {
		t.Fatalf("replayed confirmation created another job: count=%d", got)
	}

	// Group chats can discover IDs with /id but cannot run /change.
	dispatchTelegramUpdate(t, a, tg, groupTGUpdate(testTelegramChatID, 999, 12, "/id"))
	requireLastContains(t, tg, testTelegramGroup, "Chat ID: <code>"+testTelegramGroup+"</code>", "Your user ID: <code>999</code>")
	dispatchTelegramUpdate(t, a, tg, groupTGUpdate(testTelegramChatID, 111, 13, "/change"))
	requireLastContains(t, tg, testTelegramGroup, "private chat", "not accepted in groups")
	dispatchTelegramUpdate(t, a, tg, groupTGUpdate(testTelegramChatID, 111, 14, "test-app-password"))
	if got := len(a.st.ListJobs(10)); got != 1 {
		t.Fatalf("group messages must not trigger jobs: count=%d", got)
	}

	// Repeated wrong app passwords lock out that Telegram user even if the
	// correct password is sent afterwards.
	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(222, 20, "/change"))
	requireLastContains(t, tg, "222", "app password")
	for i := 1; i <= 5; i++ {
		dispatchTelegramUpdate(t, a, tg, privateTGUpdate(222, int64(20+i), fmt.Sprintf("wrong-pass-%d", i)))
		if i < 5 {
			requireLastContains(t, tg, "222", "Incorrect app password", fmt.Sprintf("%d attempt(s) left", 5-i))
		} else {
			requireLastContains(t, tg, "222", "Incorrect app password", "Too many attempts")
		}
	}
	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(222, 30, "/change"))
	requireLastContains(t, tg, "222", "app password")
	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(222, 31, "test-app-password"))
	requireLastContains(t, tg, "222", "Too many incorrect app password attempts")
	if got := len(a.st.ListJobs(10)); got != 1 {
		t.Fatalf("locked-out user must not create jobs: count=%d", got)
	}
	// Clearing the failure window lets the same user use /change again, and
	// /cancel aborts without creating a job.
	a.app.telegram.mu.Lock()
	a.app.telegram.clearAuthFailuresLocked(222)
	a.app.telegram.mu.Unlock()
	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(222, 32, "/change"))
	requireLastContains(t, tg, "222", "app password")
	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(222, 33, "test-app-password"))
	requireLastContains(t, tg, "222", "Authorized for 10 minutes")
	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(222, 34, "/cancel"))
	requireLastContains(t, tg, "222", "Cancelled.")
	if got := len(a.st.ListJobs(10)); got != 1 {
		t.Fatalf("cancelled flow created a job: count=%d", got)
	}
}

func TestTelegramInlineButtonsSelectSSIDAndConfirm(t *testing.T) {
	a, tg, _ := newTelegramTestApp(t, true)
	a.waitTelegramConnected(t, tg)

	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(111, 1001, "/change"))
	requireLastContains(t, tg, "111", "app password")
	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(111, 1002, "test-app-password"))
	prompt := requireLastContains(t, tg, "111", "Choose the SSID(s) to change", "1. <b>HomeNet</b>", "2. <b>GuestNet</b>", "Tap the SSID button below")
	if strings.Contains(prompt.Text, "Reply with number(s)") {
		t.Fatalf("selection prompt still tells the user to reply with numbers:\n%s", prompt.Text)
	}

	kb := decodeInlineKeyboard(t, prompt.ReplyMarkup)
	guestData := findCallbackData(t, kb, "GuestNet")
	cancelData := findCallbackData(t, kb, "Cancel")
	if guestData == "" || cancelData == "" {
		t.Fatalf("SSID inline keyboard missing expected buttons: %+v", kb)
	}
	for _, row := range kb.InlineKeyboard {
		for _, btn := range row {
			if strings.Contains(btn.Text, "Done") || strings.Contains(btn.Text, "Select all") {
				t.Fatalf("old multi-select button still present: %+v", btn)
			}
		}
	}

	// Tapping one SSID button immediately selects it and advances.
	dispatchTelegramUpdate(t, a, tg, callbackTGUpdate(111, 1003, guestData))
	requireLastContains(t, tg, "111", "Selected SSID(s): <b>GuestNet</b>", "new WiFi password")
	clearedPrompt, _ := tg.messageByID("111", prompt.MessageID)
	if got := decodeInlineKeyboard(t, clearedPrompt.ReplyMarkup); len(got.InlineKeyboard) != 0 {
		t.Fatalf("selection keyboard was not removed after choosing an SSID: %+v", got)
	}

	// Sending the new password shows it on the Yes/Cancel confirmation prompt.
	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(111, 1004, "ButtonPass1"))
	confirmMsg := requireLastContains(t, tg, "111", "Confirm password change", "Target SSID(s): GuestNet", "New password: <code>ButtonPass1</code>", "Tap a button below to confirm or cancel")
	if strings.Contains(confirmMsg.Text, "hidden") || strings.Contains(confirmMsg.Text, "characters") {
		t.Fatalf("confirmation prompt still hides the new password:\n%s", confirmMsg.Text)
	}
	if strings.Contains(confirmMsg.Text, "Reply") && strings.Contains(confirmMsg.Text, "yes") {
		t.Fatalf("confirmation prompt still tells the user to reply yes:\n%s", confirmMsg.Text)
	}
	confirmKB := decodeInlineKeyboard(t, confirmMsg.ReplyMarkup)
	yesData := findCallbackData(t, confirmKB, "Yes")
	noData := findCallbackData(t, confirmKB, "Cancel")
	if yesData == "" || noData == "" {
		t.Fatalf("confirmation keyboard missing Yes/Cancel buttons: %+v", confirmKB)
	}

	// Press Yes and wait for the job, group notification and private summary.
	dispatchTelegramUpdate(t, a, tg, callbackTGUpdate(111, 1005, yesData))
	tg.waitFor(4*time.Second, "group notification from button confirmation", func(msgs []fakeTGSent) bool {
		for _, m := range msgs {
			if m.ChatID == testTelegramGroup && strings.Contains(m.Text, "Password: <code>ButtonPass1</code>") {
				return true
			}
		}
		return false
	})
	tg.waitFor(4*time.Second, "private completion summary from button confirmation", func(msgs []fakeTGSent) bool {
		for _, m := range msgs {
			if m.ChatID == "111" && strings.Contains(m.Text, "WiFi password change finished") {
				return true
			}
		}
		return false
	})
	foundApplyingDelete := false
	for _, d := range tg.deleteSnapshot() {
		if d.ChatID == "111" && strings.Contains(d.Text, "Applying password change") {
			foundApplyingDelete = true
		}
	}
	if !foundApplyingDelete {
		t.Fatalf("applying message was not deleted after completion: %+v", tg.deleteSnapshot())
	}
	if _, ok := tg.messageByID("111", confirmMsg.MessageID); ok {
		t.Fatalf("confirmation prompt was not deleted after Yes")
	}
	foundConfirmDelete := false
	for _, d := range tg.deleteSnapshot() {
		if d.ChatID == "111" && d.MessageID == confirmMsg.MessageID && strings.Contains(d.Text, "Confirm password change") {
			foundConfirmDelete = true
		}
	}
	if !foundConfirmDelete {
		t.Fatalf("confirmation prompt deletion not recorded: %+v", tg.deleteSnapshot())
	}
	answeredConfirmed := false
	for _, ans := range tg.answerSnapshot() {
		if strings.Contains(ans.Text, "Confirmed") {
			answeredConfirmed = true
		}
	}
	if !answeredConfirmed {
		t.Fatalf("Yes callback was not answered: %+v", tg.answerSnapshot())
	}

	a.dev.mu.Lock()
	var guestKey, hostKey string
	for _, iface := range a.dev.interfaces {
		switch iface.ID {
		case "wlan_guest":
			guestKey = iface.CurrentKey
		case "wlan0":
			hostKey = iface.CurrentKey
		}
	}
	a.dev.mu.Unlock()
	if guestKey != "ButtonPass1" || hostKey != "old-wifi-key" {
		t.Fatalf("button-selected change wrong: guest=%q host=%q", guestKey, hostKey)
	}
	jobs := a.st.ListJobs(10)
	if len(jobs) != 1 || jobs[0].Status != "success" || len(jobs[0].TargetSSIDs) != 1 || jobs[0].TargetSSIDs[0] != "GuestNet" {
		t.Fatalf("unexpected job after button flow: %+v", jobs)
	}
}

func TestTelegramInlineButtonsCancelFlow(t *testing.T) {
	a, tg, _ := newTelegramTestApp(t, true)
	a.waitTelegramConnected(t, tg)

	// Cancel from the SSID selection keyboard.
	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(111, 2001, "/change"))
	requireLastContains(t, tg, "111", "app password")
	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(111, 2002, "test-app-password"))
	prompt := requireLastContains(t, tg, "111", "Choose the SSID(s) to change")
	promptKB := decodeInlineKeyboard(t, prompt.ReplyMarkup)
	cancelData := findCallbackData(t, promptKB, "Cancel")
	dispatchTelegramUpdate(t, a, tg, callbackTGUpdate(111, prompt.MessageID, cancelData))
	cancelledPrompt, ok := tg.messageByID("111", prompt.MessageID)
	if !ok || !strings.Contains(cancelledPrompt.Text, "Cancelled.") {
		t.Fatalf("selection Cancel did not update the prompt: %+v", cancelledPrompt)
	}
	if got := decodeInlineKeyboard(t, cancelledPrompt.ReplyMarkup); len(got.InlineKeyboard) != 0 {
		t.Fatalf("selection Cancel did not remove the keyboard: %+v", got)
	}
	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(111, 2004, "1"))
	requireLastContains(t, tg, "111", "Send /change to start changing")

	// Select GuestNet via its button, then Cancel at the confirmation step.
	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(111, 2101, "/change"))
	requireLastContains(t, tg, "111", "app password")
	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(111, 2102, "test-app-password"))
	prompt = requireLastContains(t, tg, "111", "Choose the SSID(s) to change")
	promptKB = decodeInlineKeyboard(t, prompt.ReplyMarkup)
	dispatchTelegramUpdate(t, a, tg, callbackTGUpdate(111, prompt.MessageID, findCallbackData(t, promptKB, "GuestNet")))
	requireLastContains(t, tg, "111", "Selected SSID(s): <b>GuestNet</b>")
	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(111, 2104, "CancelPass1"))
	confirmMsg := requireLastContains(t, tg, "111", "Confirm password change")
	confirmKB := decodeInlineKeyboard(t, confirmMsg.ReplyMarkup)
	dispatchTelegramUpdate(t, a, tg, callbackTGUpdate(111, confirmMsg.MessageID, findCallbackData(t, confirmKB, "Cancel")))
	cancelledConfirm, ok := tg.messageByID("111", confirmMsg.MessageID)
	if !ok || !strings.Contains(cancelledConfirm.Text, "Cancelled.") {
		t.Fatalf("confirm Cancel did not update the prompt: %+v", cancelledConfirm)
	}
	if got := decodeInlineKeyboard(t, cancelledConfirm.ReplyMarkup); len(got.InlineKeyboard) != 0 {
		t.Fatalf("confirm Cancel did not remove the keyboard: %+v", got)
	}
	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(111, 2106, "yes"))
	requireLastContains(t, tg, "111", "Send /change to start")
	if jobs := a.st.ListJobs(10); len(jobs) != 0 {
		t.Fatalf("cancelled button flow created a job: %+v", jobs)
	}
	a.dev.mu.Lock()
	key := ""
	for _, iface := range a.dev.interfaces {
		if iface.ID == "wlan_guest" {
			key = iface.CurrentKey
		}
	}
	a.dev.mu.Unlock()
	if key != "old-guest-key" {
		t.Fatalf("cancelled flow changed GuestNet key to %q", key)
	}
}

func TestTelegramNotifiesGroupForWebChangeAndRollback(t *testing.T) {
	a, tg, devID := newTelegramTestApp(t, true)
	a.waitTelegramConnected(t, tg)

	// Normal web/API change: only HomeNet selected, new password posted once
	// to the configured group chat.
	out := a.doJSON("POST", "/api/change", map[string]any{
		"device_ids": []string{devID}, "mode": "custom", "password": "WebNotifyPass1", "ssids": []string{"HomeNet"},
	}, true, 200)
	job, _ := out["job"].(map[string]any)
	if job == nil || job["status"] != "success" {
		t.Fatalf("web change failed: %+v", out)
	}
	jobID, _ := job["id"].(string)
	if jobID == "" {
		t.Fatalf("web change returned no job ID: %+v", out)
	}

	tg.waitFor(4*time.Second, "group notification for web change", func(msgs []fakeTGSent) bool {
		for _, m := range msgs {
			if m.ChatID == testTelegramGroup && strings.Contains(m.Text, "WebNotifyPass1") {
				return true
			}
		}
		return false
	})
	waitStoredGroupMessage := func(wantID int64) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for {
			cfg := a.st.GetTelegramSettings()
			if cfg.LastGroupMessageID == wantID && cfg.LastGroupMessageChat == testTelegramGroup {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("stored last group message = %d chat %q, want %d chat %q", cfg.LastGroupMessageID, cfg.LastGroupMessageChat, wantID, testTelegramGroup)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	changeCount := 0
	var changeMsgID int64
	for _, m := range tg.snapshot() {
		if strings.Contains(m.Text, "WebNotifyPass1") {
			changeCount++
			changeMsgID = m.MessageID
			if m.ChatID != testTelegramGroup {
				t.Errorf("web-change password leaked outside group (chat %s): %s", m.ChatID, m.Text)
			}
			for _, want := range []string{"<code>WebNotifyPass1</code>", "Selected SSIDs: HomeNet", "Password: <code>WebNotifyPass1</code>", "Success"} {
				if !strings.Contains(m.Text, want) {
					t.Errorf("web-change group message missing %q:\n%s", want, m.Text)
				}
			}
		}
		for _, old := range []string{"old-wifi-key", "old-guest-key", "admin-key", "uplink-secret"} {
			if strings.Contains(m.Text, old) {
				t.Errorf("change notification leaked old secret %q: %s", old, m.Text)
			}
		}
	}
	if changeCount != 1 {
		t.Fatalf("expected web-change password in exactly 1 message, got %d: %+v", changeCount, tg.snapshot())
	}
	waitStoredGroupMessage(changeMsgID)
	for _, d := range tg.deleteSnapshot() {
		if d.ChatID == testTelegramGroup {
			t.Fatalf("first password notification unexpectedly deleted a group message: %+v", d)
		}
	}

	// Rollback posts the restored password only to the group, never the
	// password being rolled back.
	rbOut := a.doJSON("POST", "/api/jobs/"+jobID+"/rollback", map[string]any{}, true, 200)
	rbJob, _ := rbOut["job"].(map[string]any)
	if rbJob == nil || rbJob["status"] != "success" || rbJob["kind"] != "rollback" {
		t.Fatalf("rollback failed: %+v", rbOut)
	}
	msgs := tg.waitFor(4*time.Second, "group notification for rollback", func(msgs []fakeTGSent) bool {
		for _, m := range msgs {
			if m.ChatID == testTelegramGroup && strings.Contains(m.Text, "WiFi password rollback") && strings.Contains(m.Text, "old-wifi-key") {
				return true
			}
		}
		return false
	})
	restoredCount := 0
	var rollbackMsgID int64
	for _, m := range msgs {
		if strings.Contains(m.Text, "WiFi password rollback") {
			rollbackMsgID = m.MessageID
			if !strings.Contains(m.Text, "Password: <code>old-wifi-key</code>") || !strings.Contains(m.Text, "Selected SSIDs: HomeNet") {
				t.Errorf("rollback notification missing restored password details: %s", m.Text)
			}
			if strings.Contains(m.Text, "WebNotifyPass1") {
				t.Errorf("rollback notification leaked the rolled-back password: %s", m.Text)
			}
		}
		if strings.Contains(m.Text, "old-wifi-key") {
			restoredCount++
			if m.ChatID != testTelegramGroup {
				t.Errorf("restored password leaked outside group (chat %s): %s", m.ChatID, m.Text)
			}
		}
	}
	if restoredCount != 1 {
		t.Fatalf("expected restored password in exactly 1 message, got %d", restoredCount)
	}
	waitStoredGroupMessage(rollbackMsgID)
	deletedPrevious := false
	for _, d := range tg.deleteSnapshot() {
		if d.ChatID == testTelegramGroup && d.MessageID == changeMsgID {
			deletedPrevious = true
		}
	}
	if !deletedPrevious {
		t.Fatalf("new password notification did not delete previous group message %d: %+v", changeMsgID, tg.deleteSnapshot())
	}

	// A failed-job notice has no password, so it must not delete the last
	// working password message or replace the tracked message ID.
	failedJob := store.Job{
		Kind: "change", Status: "failed",
		Devices: []store.DeviceResult{{DeviceName: "Dead AP", Status: "failed", Message: "offline"}},
	}
	deletesBeforeFailed := len(tg.deleteSnapshot())
	a.app.telegram.sendJobNotification(failedJob)
	tg.waitFor(4*time.Second, "failed job notification", func(msgs []fakeTGSent) bool {
		for _, m := range msgs {
			if m.ChatID == testTelegramGroup && strings.Contains(m.Text, "Dead AP") && strings.Contains(m.Text, "offline") {
				return true
			}
		}
		return false
	})
	if got := len(tg.deleteSnapshot()); got != deletesBeforeFailed {
		t.Fatalf("failed-job notification deleted a previous message: deletes=%+v", tg.deleteSnapshot())
	}
	if cfg := a.st.GetTelegramSettings(); cfg.LastGroupMessageID != rollbackMsgID {
		t.Fatalf("failed-job notice replaced tracked password message ID: got %d want %d", cfg.LastGroupMessageID, rollbackMsgID)
	}
	a.dev.mu.Lock()
	var hostKey, guestKey string
	for _, iface := range a.dev.interfaces {
		switch iface.ID {
		case "wlan0":
			hostKey = iface.CurrentKey
		case "wlan_guest":
			guestKey = iface.CurrentKey
		}
	}
	a.dev.mu.Unlock()
	if hostKey != "old-wifi-key" || guestKey != "old-guest-key" {
		t.Fatalf("rollback did not restore host/guest keys: host=%q guest=%q", hostKey, guestKey)
	}

	// Turning off group notifications stops password messages while leaving
	// the bot enabled. Existing saved token is kept with a blank token field.
	saveOut := a.doJSON("POST", "/api/settings/telegram", map[string]any{
		"enabled": true, "bot_token": "", "group_chat_id": testTelegramGroup,
		"notify_group": false, "allowed_user_ids": "111, 222",
	}, true, 200)
	if saveOut["notify_group"] != false || saveOut["bot_token_set"] != true {
		t.Fatalf("unexpected settings after disabling group notifications: %+v", saveOut)
	}
	noNotify := a.doJSON("POST", "/api/change", map[string]any{
		"device_ids": []string{devID}, "mode": "custom", "password": "NoNotifyPass1", "ssids": []string{"GuestNet"},
	}, true, 200)
	noJob, _ := noNotify["job"].(map[string]any)
	if noJob == nil || noJob["status"] != "success" {
		t.Fatalf("change with group notifications off failed: %+v", noNotify)
	}
	time.Sleep(300 * time.Millisecond)
	for _, m := range tg.snapshot() {
		if strings.Contains(m.Text, "NoNotifyPass1") {
			t.Fatalf("password posted to Telegram despite notify_group=false: %+v", m)
		}
	}
}

func TestTelegramChangeRefreshesAllDevicesBeforeListingSSIDs(t *testing.T) {
	a, tg, _ := newTelegramTestApp(t, true)
	a.waitTelegramConnected(t, tg)

	// Make the stored snapshot stale and timestamp old.
	devs := a.st.ListDevices()
	if len(devs) != 1 {
		t.Fatalf("expected 1 device, got %d", len(devs))
	}
	dev := devs[0]
	oldSeen := time.Now().UTC().Add(-time.Hour)
	dev.LastSeen = oldSeen
	dev.LastError = "old stale error"
	if err := a.st.SaveDevice(dev); err != nil {
		t.Fatalf("SaveDevice: %v", err)
	}

	// Rename a live SSID and change its enabled state behind the app's back.
	a.dev.mu.Lock()
	for i := range a.dev.interfaces {
		if a.dev.interfaces[i].ID == "wlan_guest" {
			a.dev.interfaces[i].SSID = "GuestNet Live"
		}
	}
	beforeOpens := a.dev.openCalls
	a.dev.mu.Unlock()

	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(111, 40, "/change"))
	requireLastContains(t, tg, "111", "app password")
	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(111, 41, "test-app-password"))

	// The bot should refresh every device, then list the live SSID rather than
	// the stale stored one.
	prompt := requireLastContains(t, tg, "111", "Authorized for 10 minutes", "<b>GuestNet Live</b>", "<b>HomeNet</b>")
	if strings.Contains(prompt.Text, "<b>GuestNet</b>") {
		t.Fatalf("prompt still shows stale SSID:\n%s", prompt.Text)
	}
	progress := false
	for _, d := range tg.deleteSnapshot() {
		if d.ChatID == "111" && strings.Contains(d.Text, "App password accepted. Refreshing all saved devices") {
			progress = true
		}
	}
	if !progress {
		t.Fatalf("refresh progress message was not deleted after refresh: %+v", tg.deleteSnapshot())
	}
	a.dev.mu.Lock()
	afterOpens := a.dev.openCalls
	a.dev.mu.Unlock()
	if afterOpens <= beforeOpens {
		t.Fatalf("router was not probed during Telegram /change: openCalls %d -> %d", beforeOpens, afterOpens)
	}
	stored, ok := a.st.GetDevice(dev.ID)
	if !ok {
		t.Fatal("device missing after refresh")
	}
	if stored.LastError != "" || !stored.LastSeen.After(oldSeen) {
		t.Fatalf("stored device not refreshed: lastSeen=%v lastError=%q", stored.LastSeen, stored.LastError)
	}
	foundLive := false
	for _, iface := range stored.Interfaces {
		if iface.ID == "wlan_guest" && iface.SSID == "GuestNet Live" {
			foundLive = true
		}
	}
	if !foundLive {
		t.Fatalf("stored snapshot not refreshed from router: %+v", stored.Interfaces)
	}
	if jobs := a.st.ListJobs(10); len(jobs) != 0 {
		t.Fatalf("refresh alone must not create a change job: %+v", jobs)
	}
	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(111, 42, "/cancel"))
	requireLastContains(t, tg, "111", "Cancelled.")

	// If the single device cannot be refreshed, its stale SSIDs must not be
	// offered and the flow must be aborted with a clear message.
	a.dev.mu.Lock()
	a.dev.failNextOpens = 1
	a.dev.mu.Unlock()
	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(111, 43, "/change"))
	requireLastContains(t, tg, "111", "app password")
	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(111, 44, "test-app-password"))
	requireLastContains(t, tg, "111", "could not be refreshed", "no reachable device")
	stored, _ = a.st.GetDevice(dev.ID)
	if !strings.Contains(stored.LastError, "temporarily unreachable") {
		t.Fatalf("failed Telegram refresh did not store last_error: %q", stored.LastError)
	}
	// Flow is over: sending a number starts no selection.
	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(111, 45, "1"))
	requireLastContains(t, tg, "111", "Send /change to start changing")

	// A later /change refreshes successfully again and lists live SSIDs.
	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(111, 46, "/change"))
	requireLastContains(t, tg, "111", "app password")
	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(111, 47, "test-app-password"))
	requireLastContains(t, tg, "111", "Authorized for 10 minutes", "<b>GuestNet Live</b>")
	dispatchTelegramUpdate(t, a, tg, privateTGUpdate(111, 48, "/cancel"))
	requireLastContains(t, tg, "111", "Cancelled.")
}

func TestTelegramJobNotificationFormatting(t *testing.T) {
	job := store.Job{
		Kind: "change", Status: "success", Mode: "custom",
		TargetSSIDs: []string{"Cafe <5G> & More"},
		Devices: []store.DeviceResult{{
			DeviceID: "dev1", DeviceName: "AP <1> & <2>", Status: "success",
			Changes: []driver.KeyChange{{
				Band: "5 GHz", SSID: "Cafe <5G> & More", OldKey: "old-secret-key", NewKey: "New<&>Pass1",
			}},
		}},
	}
	msg := formatJobNotification(job)
	for _, want := range []string{
		"Status: <b>Success</b>",
		"Selected SSIDs: Cafe &lt;5G&gt; &amp; More",
		"Password: <code>New&lt;&amp;&gt;Pass1</code>",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("formatted notification missing %q:\n%s", want, msg)
		}
	}
	if strings.Contains(msg, "old-secret-key") {
		t.Fatalf("formatted notification leaked old key:\n%s", msg)
	}
	if strings.Contains(msg, "New<&>Pass1") {
		t.Fatalf("formatted notification did not HTML-escape new key:\n%s", msg)
	}
	if strings.Contains(msg, "AP &lt;1&gt;") || strings.Contains(msg, "5 GHz") {
		t.Fatalf("success notification should not list device/band details:\n%s", msg)
	}
	if strings.Contains(msg, "Sent only to this configured group") {
		t.Fatalf("notification still contains footer:\n%s", msg)
	}

	// Same password on multiple devices/bands is printed once; different
	// passwords are each printed with the affected device/SSID label.
	shared := store.Job{
		Kind: "change", Status: "success",
		TargetSSIDs: []string{"lagoland"},
		Devices: []store.DeviceResult{
			{
				DeviceName: "Archer A6 - Lagoland Hall", Status: "success",
				Changes: []driver.KeyChange{
					{Band: "2.4 GHz", SSID: "lagoland", NewKey: "MerryBerry"},
					{Band: "5 GHz", SSID: "lagoland", NewKey: "MerryBerry"},
				},
			},
			{
				DeviceName: "Comfast Lagoland Tree Back", Status: "success",
				Changes: []driver.KeyChange{
					{Band: "2.4 GHz", SSID: "lagoland", NewKey: "MerryBerry"},
				},
			},
		},
	}
	sharedMsg := formatJobNotification(shared)
	for _, want := range []string{
		"Status: <b>Success</b>",
		"Selected SSIDs: lagoland",
		"Password: <code>MerryBerry</code>",
	} {
		if !strings.Contains(sharedMsg, want) {
			t.Errorf("shared-password notification missing %q:\n%s", want, sharedMsg)
		}
	}
	if got := strings.Count(sharedMsg, "Password:"); got != 1 {
		t.Errorf("shared password printed %d times, want 1:\n%s", got, sharedMsg)
	}
	if strings.Contains(sharedMsg, "Archer A6") {
		t.Errorf("success notification should not list device details:\n%s", sharedMsg)
	}

	grouped := store.Job{
		Kind: "change", Status: "success",
		Devices: []store.DeviceResult{{
			DeviceName: "AP", Status: "success",
			Changes: []driver.KeyChange{
				{Band: "2.4 GHz", SSID: "HomeNet", OldKey: "old", NewKey: "SharedPass1"},
				{Band: "5 GHz", SSID: "HomeNet", OldKey: "old", NewKey: "SharedPass1"},
				{Band: "2.4 GHz", SSID: "GuestNet", OldKey: "old", NewKey: "SharedPass1"},
				{Band: "5 GHz", SSID: "GuestNet", OldKey: "old", NewKey: "SharedPass1"},
				{Band: "2.4 GHz", SSID: "Split", OldKey: "old", NewKey: "KeyA1"},
				{Band: "5 GHz", SSID: "Split", OldKey: "old", NewKey: "KeyB2"},
			},
		}},
	}
	groupedMsg := formatJobNotification(grouped)
	for _, want := range []string{
		"Password: <code>SharedPass1</code> — AP (HomeNet), AP (GuestNet)",
		"Password: <code>KeyA1</code> — AP (Split)",
		"Password: <code>KeyB2</code> — AP (Split)",
	} {
		if !strings.Contains(groupedMsg, want) {
			t.Errorf("multi-password notification missing %q:\n%s", want, groupedMsg)
		}
	}
	if got := strings.Count(groupedMsg, "Password:"); got != 3 {
		t.Errorf("expected 3 distinct password rows, got %d:\n%s", got, groupedMsg)
	}

	// Unverified/failed results include the reason, and failed results never
	// include any password even if changes were recorded.
	unverified := store.Job{
		Kind: "rollback", Status: "partial",
		Devices: []store.DeviceResult{
			{DeviceName: "AP", Status: "unverified", Message: "Device is reachable, but read-back verification failed: saved password does not match", Changes: []driver.KeyChange{{Band: "2.4 GHz", SSID: "Net", NewKey: "RestorePass1"}}},
			{DeviceName: "Dead AP", Status: "failed", Message: "offline", Changes: []driver.KeyChange{{Band: "2.4 GHz", SSID: "Net", NewKey: "ShouldNotLeak"}}},
		},
	}
	msg = formatJobNotification(unverified)
	for _, want := range []string{
		"WiFi password rollback",
		"Status: <b>Partial</b>",
		"Selected SSIDs: Net",
		"Password: <code>RestorePass1</code>",
		"Dead AP", "Failed: offline",
		"AP", "Unverified: Device is reachable, but read-back verification failed: saved password does not match",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("unverified/failed formatting missing %q:\n%s", want, msg)
		}
	}
	if strings.Contains(msg, "ShouldNotLeak") {
		t.Fatalf("failed device password must not be included:\n%s", msg)
	}

	// A fully failed job has no Password line, only the failure reasons.
	failed := store.Job{
		Kind: "change", Status: "failed", TargetSSIDs: []string{"GuestNet"},
		Devices: []store.DeviceResult{{DeviceName: "Dead AP", Status: "failed", Message: "offline"}},
	}
	failedMsg := formatJobNotification(failed)
	for _, want := range []string{"Status: <b>Failed</b>", "Selected SSIDs: GuestNet", "Dead AP", "Failed: offline"} {
		if !strings.Contains(failedMsg, want) {
			t.Errorf("failed notification missing %q:\n%s", want, failedMsg)
		}
	}
	if strings.Contains(failedMsg, "Password:") {
		t.Fatalf("all-failed notification should not include a password:\n%s", failedMsg)
	}

	// Very large jobs are truncated below Telegram's 4096-character limit.
	big := store.Job{Kind: "change", Status: "success"}
	for i := 0; i < 200; i++ {
		big.Devices = append(big.Devices, store.DeviceResult{
			DeviceName: fmt.Sprintf("Device-%03d", i), Status: "success",
			Changes: []driver.KeyChange{{Band: "2.4 GHz", SSID: "SomeNetworkName", NewKey: fmt.Sprintf("GeneratedPassword%04d", i)}},
		})
	}
	bigMsg := formatJobNotification(big)
	if len(bigMsg) > 4096 {
		t.Fatalf("notification exceeds Telegram limit: %d bytes", len(bigMsg))
	}
	if !strings.Contains(bigMsg, "truncated") {
		t.Fatalf("large notification was not marked truncated")
	}
}
