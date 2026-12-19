package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"wifirotate/internal/driver"
	"wifirotate/internal/store"
)

const (
	defaultTelegramAPIBase = "https://api.telegram.org"
	telegramPollTimeoutSec = 20
	telegramFlowTTL        = 10 * time.Minute
	telegramAuthWindow     = 10 * time.Minute
	telegramMaxFlows       = 100
	telegramMaxAuthFails   = 5
	telegramAuthFailWindow = 10 * time.Minute
	telegramMessageLimit   = 4000
)

// ---- Telegram Bot API client ----

type tgClient struct {
	base       string
	token      string
	httpClient *http.Client
}

type tgAPIResponse struct {
	OK          bool            `json:"ok"`
	Result      json.RawMessage `json:"result"`
	Description string          `json:"description"`
	ErrorCode   int             `json:"error_code"`
}

type tgUser struct {
	ID        int64  `json:"id"`
	IsBot     bool   `json:"is_bot"`
	FirstName string `json:"first_name"`
	Username  string `json:"username"`
}

type tgChat struct {
	ID    int64  `json:"id"`
	Type  string `json:"type"`
	Title string `json:"title"`
}

type tgMessage struct {
	MessageID int64   `json:"message_id"`
	From      *tgUser `json:"from"`
	Chat      tgChat  `json:"chat"`
	Date      int64   `json:"date"`
	Text      string  `json:"text"`
}

type tgCallbackQuery struct {
	ID      string     `json:"id"`
	From    *tgUser    `json:"from"`
	Message *tgMessage `json:"message"`
	Data    string     `json:"data"`
}

type tgUpdate struct {
	UpdateID      int64            `json:"update_id"`
	Message       *tgMessage       `json:"message"`
	CallbackQuery *tgCallbackQuery `json:"callback_query"`
}

type tgInlineKeyboardButton struct {
	Text         string `json:"text"`
	CallbackData string `json:"callback_data,omitempty"`
}

type tgInlineKeyboardMarkup struct {
	InlineKeyboard [][]tgInlineKeyboardButton `json:"inline_keyboard"`
}

func emptyInlineKeyboard() tgInlineKeyboardMarkup {
	return tgInlineKeyboardMarkup{InlineKeyboard: [][]tgInlineKeyboardButton{}}
}

func newTGClient(base, token string, hc *http.Client) *tgClient {
	return &tgClient{base: strings.TrimRight(base, "/"), token: token, httpClient: hc}
}

func (c *tgClient) call(ctx context.Context, method string, params map[string]any, out any) error {
	body, err := json.Marshal(params)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/bot"+c.token+"/"+method, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return err
	}
	var api tgAPIResponse
	if err := json.Unmarshal(raw, &api); err != nil {
		return fmt.Errorf("Telegram API %s returned unexpected HTTP %d response", method, resp.StatusCode)
	}
	if !api.OK || resp.StatusCode >= 400 {
		msg := strings.TrimSpace(api.Description)
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		return fmt.Errorf("Telegram API %s failed: %s", method, msg)
	}
	if out != nil && len(api.Result) > 0 {
		t := bytes.TrimSpace(api.Result)
		if len(t) > 0 && string(t) != "true" && string(t) != "null" {
			if err := json.Unmarshal(t, out); err != nil {
				return fmt.Errorf("Telegram API %s returned an unexpected result", method)
			}
		}
	}
	return nil
}

func (c *tgClient) getMe(ctx context.Context) (string, error) {
	var res struct {
		Username string `json:"username"`
	}
	if err := c.call(ctx, "getMe", map[string]any{}, &res); err != nil {
		return "", err
	}
	return res.Username, nil
}

func (c *tgClient) getUpdates(ctx context.Context, offset int64, timeoutSec int) ([]tgUpdate, error) {
	params := map[string]any{
		"offset":          offset,
		"timeout":         timeoutSec,
		"allowed_updates": []string{"message", "callback_query"},
	}
	var updates []tgUpdate
	if err := c.call(ctx, "getUpdates", params, &updates); err != nil {
		return nil, err
	}
	return updates, nil
}

func (c *tgClient) sendMessage(ctx context.Context, chatID any, htmlText string) (int64, error) {
	return c.sendMessageWithMarkup(ctx, chatID, htmlText, nil)
}

func (c *tgClient) sendMessageWithMarkup(ctx context.Context, chatID any, htmlText string, markup any) (int64, error) {
	params := map[string]any{
		"chat_id":                  chatID,
		"text":                     htmlText,
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	}
	if markup != nil {
		params["reply_markup"] = markup
	}
	var res struct {
		MessageID int64 `json:"message_id"`
	}
	if err := c.call(ctx, "sendMessage", params, &res); err != nil {
		return 0, err
	}
	return res.MessageID, nil
}

func (c *tgClient) editMessageText(ctx context.Context, chatID any, messageID int64, htmlText string, markup any) error {
	params := map[string]any{
		"chat_id":                  chatID,
		"message_id":               messageID,
		"text":                     htmlText,
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	}
	if markup != nil {
		params["reply_markup"] = markup
	}
	return c.call(ctx, "editMessageText", params, nil)
}

func (c *tgClient) editMessageReplyMarkup(ctx context.Context, chatID any, messageID int64, markup any) error {
	return c.call(ctx, "editMessageReplyMarkup", map[string]any{
		"chat_id": chatID, "message_id": messageID, "reply_markup": markup,
	}, nil)
}

func (c *tgClient) answerCallbackQuery(ctx context.Context, callbackID, text string) error {
	params := map[string]any{"callback_query_id": callbackID}
	if text != "" {
		params["text"] = text
	}
	return c.call(ctx, "answerCallbackQuery", params, nil)
}

func (c *tgClient) deleteMessage(ctx context.Context, chatID any, messageID int64) error {
	return c.call(ctx, "deleteMessage", map[string]any{"chat_id": chatID, "message_id": messageID}, nil)
}

func sanitizeTelegramError(err error, token string) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if token != "" {
		msg = strings.ReplaceAll(msg, token, "<token>")
	}
	if len(msg) > 300 {
		msg = msg[:300] + "…"
	}
	return msg
}

func telegramChatIDValue(raw string) any {
	raw = strings.TrimSpace(raw)
	if id, err := strconv.ParseInt(raw, 10, 64); err == nil {
		return id
	}
	return raw
}

func validTelegramGroupChatID(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return false
	}
	if strings.HasPrefix(raw, "@") {
		if len(raw) < 2 {
			return false
		}
		for _, r := range raw[1:] {
			if !(r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r)) {
				return false
			}
		}
		return true
	}
	// Telegram group/supergroup IDs are always negative. Reject positive IDs
	// so passwords cannot accidentally be configured to a private user chat.
	id, err := strconv.ParseInt(raw, 10, 64)
	return err == nil && id < 0
}

// ---- Telegram service ----

type telegramService struct {
	srv        *Server
	apiBase    string
	httpClient *http.Client

	mu           sync.Mutex
	running      bool
	username     string
	lastError    string
	started      bool
	flows        map[int64]*telegramFlow
	authFailures map[int64]*telegramAuthLimit

	reloadCh chan struct{}
	notifyCh chan store.Job
	jobSem   chan struct{}
}

type telegramStatus struct {
	Running   bool   `json:"running"`
	Username  string `json:"username,omitempty"`
	LastError string `json:"last_error,omitempty"`
}

type telegramAuthLimit struct {
	failures int
	reset    time.Time
}

func newTelegramService(s *Server) *telegramService {
	tr := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		MaxIdleConns:        4,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     60 * time.Second,
	}
	return &telegramService{
		srv:          s,
		apiBase:      defaultTelegramAPIBase,
		httpClient:   &http.Client{Transport: tr, Timeout: 45 * time.Second},
		flows:        make(map[int64]*telegramFlow),
		authFailures: make(map[int64]*telegramAuthLimit),
		reloadCh:     make(chan struct{}, 1),
		notifyCh:     make(chan store.Job, 16),
		jobSem:       make(chan struct{}, 1),
	}
}

func (t *telegramService) Start(ctx context.Context) {
	t.mu.Lock()
	if t.started {
		t.mu.Unlock()
		return
	}
	t.started = true
	t.mu.Unlock()
	go t.notifyLoop(ctx)
	go t.run(ctx)
}

func (t *telegramService) Reload() {
	select {
	case t.reloadCh <- struct{}{}:
	default:
	}
}

func (t *telegramService) Status() telegramStatus {
	t.mu.Lock()
	defer t.mu.Unlock()
	return telegramStatus{Running: t.running, Username: t.username, LastError: t.lastError}
}

func (t *telegramService) setState(running bool, username, lastErr string) {
	t.mu.Lock()
	t.running, t.username, t.lastError = running, username, lastErr
	t.mu.Unlock()
}

func (t *telegramService) run(ctx context.Context) {
	for {
		cfg := t.srv.store.GetTelegramSettings()
		if !cfg.Enabled || strings.TrimSpace(cfg.BotToken) == "" {
			t.setState(false, "", "")
			select {
			case <-ctx.Done():
				return
			case <-t.reloadCh:
				continue
			}
		}
		botCtx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func(cfg store.TelegramSettings) {
			defer close(done)
			t.runBot(botCtx, cfg)
		}(cfg)
		select {
		case <-ctx.Done():
			cancel()
			<-done
			return
		case <-t.reloadCh:
			cancel()
			<-done
			continue
		}
	}
}

func (t *telegramService) runBot(ctx context.Context, cfg store.TelegramSettings) {
	client := newTGClient(t.apiBase, cfg.BotToken, t.httpClient)
	username := ""
	backoff := 2 * time.Second
	for username == "" {
		meCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		u, err := client.getMe(meCtx)
		cancel()
		if err == nil && u != "" {
			username = u
			break
		}
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			err = fmt.Errorf("Telegram getMe returned no bot username")
		}
		t.setState(false, "", sanitizeTelegramError(err, cfg.BotToken))
		if !sleepCtx(ctx, backoff) {
			return
		}
		if backoff < 30*time.Second {
			backoff *= 2
		}
	}
	_ = t.srv.store.UpdateTelegramBotUsername(username)
	cfg.BotUsername = username
	offset := cfg.LastUpdateID
	t.setState(true, username, "")
	backoff = 2 * time.Second
	for {
		pollCtx, cancel := context.WithTimeout(ctx, time.Duration(telegramPollTimeoutSec+15)*time.Second)
		updates, err := client.getUpdates(pollCtx, offset, telegramPollTimeoutSec)
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			t.setState(true, username, sanitizeTelegramError(err, cfg.BotToken))
			if !sleepCtx(ctx, backoff) {
				return
			}
			if backoff < 30*time.Second {
				backoff *= 2
			}
			continue
		}
		backoff = 2 * time.Second
		t.setState(true, username, "")
		if len(updates) == 0 {
			if !sleepCtx(ctx, 50*time.Millisecond) {
				return
			}
			continue
		}
		for _, up := range updates {
			if up.UpdateID < offset {
				continue
			}
			// Persist the offset before acting so a crash/restart cannot replay
			// a password-changing command.
			offset = up.UpdateID + 1
			_ = t.srv.store.AdvanceTelegramUpdateID(offset)
			t.handleUpdate(client, cfg, up)
		}
	}
}

// ---- Job notifications ----

// NotifyJob queues a completed change/rollback job for the configured group.
// It never blocks a request and never sends to any chat other than the one
// configured in Telegram settings.
func (t *telegramService) NotifyJob(job store.Job) {
	select {
	case t.notifyCh <- job:
	default:
	}
}

func (t *telegramService) notifyLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case job := <-t.notifyCh:
			t.sendJobNotification(job)
		}
	}
}

func jobNotificationHasPasswords(job store.Job) bool {
	for _, res := range job.Devices {
		if res.Status != "success" && res.Status != "unverified" {
			continue
		}
		for _, c := range res.Changes {
			if c.NewKey != "" {
				return true
			}
		}
	}
	return false
}

func (t *telegramService) sendJobNotification(job store.Job) {
	cfg := t.srv.store.GetTelegramSettings()
	if !cfg.Enabled || !cfg.NotifyGroup || strings.TrimSpace(cfg.BotToken) == "" || strings.TrimSpace(cfg.GroupChatID) == "" {
		return
	}
	msg := formatJobNotification(job)
	if msg == "" {
		return
	}
	client := newTGClient(t.apiBase, cfg.BotToken, t.httpClient)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	chatIDValue := telegramChatIDValue(cfg.GroupChatID)
	newMessageID, err := client.sendMessage(ctx, chatIDValue, msg)
	if err != nil {
		log.Printf("telegram group notification failed: %s", sanitizeTelegramError(err, cfg.BotToken))
		return
	}
	// Only password-bearing notifications replace the previous group message;
	// a failed-job notice must not delete the last known working password.
	if !jobNotificationHasPasswords(job) {
		return
	}
	if cfg.LastGroupMessageID > 0 && cfg.LastGroupMessageChat == cfg.GroupChatID {
		if err := client.deleteMessage(ctx, chatIDValue, cfg.LastGroupMessageID); err != nil {
			log.Printf("telegram previous group notification delete failed: %s", sanitizeTelegramError(err, cfg.BotToken))
		}
	}
	if newMessageID > 0 {
		if err := t.srv.store.SetTelegramLastGroupMessage(cfg.GroupChatID, newMessageID); err != nil {
			log.Printf("telegram previous group message could not be saved: %v", err)
		}
	}
}

func statusText(status string) string {
	switch status {
	case "success":
		return "Success"
	case "partial":
		return "Partial"
	case "failed":
		return "Failed"
	case "unverified":
		return "Unverified"
	case "running":
		return "Running"
	default:
		return status
	}
}

func formatJobNotification(job store.Job) string {
	var lines []string
	kind := "WiFi password change"
	if job.Kind == "rollback" {
		kind = "WiFi password rollback"
	}
	lines = append(lines, "<b>"+kind+" completed</b>")
	lines = append(lines, "Status: <b>"+html.EscapeString(statusText(job.Status))+"</b>")

	// Selected SSIDs: use the recorded target list, or derive it from the
	// changed interfaces for older jobs (for example rollbacks).
	ssids := append([]string(nil), job.TargetSSIDs...)
	if len(ssids) == 0 {
		seenSSID := make(map[string]bool)
		for _, res := range job.Devices {
			for _, c := range res.Changes {
				if c.SSID != "" && !seenSSID[c.SSID] {
					seenSSID[c.SSID] = true
					ssids = append(ssids, c.SSID)
				}
			}
		}
	}
	if len(ssids) > 0 {
		escaped := make([]string, len(ssids))
		for i, s := range ssids {
			escaped[i] = html.EscapeString(s)
		}
		lines = append(lines, "Selected SSIDs: "+strings.Join(escaped, ", "))
	}

	// Print each distinct new/restored password once. When every successful
	// (or unverified) change uses the same password, this is a single
	// "Password:" line; otherwise each password is labelled with the devices
	// and SSIDs it applies to.
	type passwordRow struct {
		Key    string
		Labels []string
	}
	var passwords []passwordRow
	passwordIndex := make(map[string]int)
	var errorLines []string
	for _, res := range job.Devices {
		deviceName := strings.TrimSpace(res.DeviceName)
		if deviceName == "" {
			deviceName = res.BaseURL
		}
		if res.Status != "success" {
			detail := "• <b>" + html.EscapeString(deviceName) + "</b> — " + html.EscapeString(statusText(res.Status))
			if res.Message != "" {
				detail += ": " + html.EscapeString(res.Message)
			}
			errorLines = append(errorLines, detail)
		}
		if res.Status != "success" && res.Status != "unverified" {
			continue
		}
		for _, c := range res.Changes {
			if c.NewKey == "" {
				continue
			}
			idx, ok := passwordIndex[c.NewKey]
			if !ok {
				idx = len(passwords)
				passwordIndex[c.NewKey] = idx
				passwords = append(passwords, passwordRow{Key: c.NewKey})
			}
			label := deviceName
			if c.SSID != "" {
				label += " (" + c.SSID + ")"
			}
			seenLabel := false
			for _, existing := range passwords[idx].Labels {
				if existing == label {
					seenLabel = true
					break
				}
			}
			if !seenLabel {
				passwords[idx].Labels = append(passwords[idx].Labels, label)
			}
		}
	}
	if len(passwords) == 1 {
		lines = append(lines, "Password: <code>"+html.EscapeString(passwords[0].Key)+"</code>")
	} else {
		for _, row := range passwords {
			detail := "Password: <code>" + html.EscapeString(row.Key) + "</code>"
			if len(row.Labels) > 0 {
				escaped := make([]string, len(row.Labels))
				for i, label := range row.Labels {
					escaped[i] = html.EscapeString(label)
				}
				detail += " — " + strings.Join(escaped, ", ")
			}
			lines = append(lines, detail)
		}
	}
	lines = append(lines, errorLines...)

	// Respect Telegram's message length limit by adding whole lines only.
	var out strings.Builder
	for _, line := range lines {
		if out.Len()+len(line)+1 > telegramMessageLimit-40 {
			out.WriteString("\n… (truncated; see the app history for full results)")
			break
		}
		if out.Len() > 0 {
			out.WriteByte('\n')
		}
		out.WriteString(line)
	}
	return out.String()
}

// ---- Bot commands and conversation flow ----

const (
	flowAwaitAppPassword = "app_password"
	flowAwaitTargets     = "targets"
	flowAwaitNewPassword = "new_password"
	flowAwaitConfirm     = "confirm"

	tgCallbackSSIDPrefix = "ssid:"
	tgCallbackSSIDCancel = "ssid:cancel"
	tgCallbackConfirmYes = "confirm:yes"
	tgCallbackConfirmNo  = "confirm:no"
)

type telegramSSIDOption struct {
	Name    string
	Bands   []string
	Devices []string
}

type telegramFlow struct {
	UserID              int64
	ChatID              int64
	Stage               string
	Expires             time.Time
	AuthUntil           time.Time
	Available           []telegramSSIDOption
	Targets             []string
	DeviceIDs           []string
	NewPassword         string
	AuthPromptMessageID int64
	PromptMessageID     int64
	ConfirmMessageID    int64
}

func telegramHelpText() string {
	return "<b>WiFi Rotator Telegram bot</b>\n\n" +
		"<b>Change WiFi password (private chat only):</b>\n" +
		"1. Send /change\n" +
		"2. Send your app password when asked\n" +
		"3. The bot refreshes all saved devices and lists their current SSIDs\n" +
		"4. Tap the SSID button to choose it\n" +
		"5. Send the new WiFi password, then tap Yes to confirm\n\n" +
		"Commands:\n" +
		"/change — start a password change (asks for your app password)\n" +
		"/cancel — abort the current flow\n" +
		"/id — show the current chat ID and your Telegram user ID\n" +
		"/help — show this help\n\n" +
		"<b>Group setup:</b>\n" +
		"Add the bot to your notification group and send /id there to get the group chat ID. Paste that ID into the app's Telegram settings. New passwords are posted only to that configured group."
}

func telegramUserAllowed(cfg store.TelegramSettings, userID int64) bool {
	if len(cfg.AllowedUserIDs) == 0 {
		return true
	}
	uid := strconv.FormatInt(userID, 10)
	for _, id := range cfg.AllowedUserIDs {
		if id == uid {
			return true
		}
	}
	return false
}

func (t *telegramService) reply(client *tgClient, chatID int64, text string) {
	t.replyWithKeyboard(client, chatID, text, nil)
}

func (t *telegramService) replyWithKeyboard(client *tgClient, chatID int64, text string, markup any) int64 {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	id, err := client.sendMessageWithMarkup(ctx, chatID, text, markup)
	if err != nil {
		log.Printf("telegram reply failed: %s", sanitizeTelegramError(err, client.token))
		return 0
	}
	return id
}

func (t *telegramService) editMessage(client *tgClient, chatID, messageID int64, text string, markup any) error {
	if messageID <= 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := client.editMessageText(ctx, chatID, messageID, text, markup); err != nil {
		log.Printf("telegram message edit failed: %s", sanitizeTelegramError(err, client.token))
		return err
	}
	return nil
}

func (t *telegramService) clearKeyboard(client *tgClient, chatID, messageID int64) {
	if messageID <= 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := client.editMessageReplyMarkup(ctx, chatID, messageID, emptyInlineKeyboard()); err != nil {
		log.Printf("telegram keyboard removal failed: %s", sanitizeTelegramError(err, client.token))
	}
}

func (t *telegramService) answerCallback(client *tgClient, callbackID, text string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.answerCallbackQuery(ctx, callbackID, text); err != nil {
		log.Printf("telegram callback answer failed: %s", sanitizeTelegramError(err, client.token))
	}
}

func parseBotCommand(text string) (command, mention string) {
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return "", ""
	}
	cmd := fields[0]
	if at := strings.IndexByte(cmd, '@'); at >= 0 {
		mention = strings.ToLower(cmd[at+1:])
		cmd = cmd[:at]
	}
	return strings.ToLower(cmd), mention
}

func (t *telegramService) handleUpdate(client *tgClient, cfg store.TelegramSettings, up tgUpdate) {
	if up.CallbackQuery != nil {
		t.handleCallbackQuery(client, cfg, up.CallbackQuery)
		return
	}
	if up.Message == nil || up.Message.From == nil || up.Message.From.IsBot {
		return
	}
	msg := up.Message
	raw := msg.Text
	text := strings.TrimSpace(raw)
	if text == "" {
		return
	}
	chatID := msg.Chat.ID
	userID := msg.From.ID
	isPrivate := msg.Chat.Type == "private"

	if strings.HasPrefix(text, "/") {
		cmd, mention := parseBotCommand(text)
		if mention != "" && cfg.BotUsername != "" && !strings.EqualFold(mention, cfg.BotUsername) {
			return
		}
		switch cmd {
		case "/id":
			t.reply(client, chatID, fmt.Sprintf(
				"Chat ID: <code>%d</code>\nYour user ID: <code>%d</code>\nChat type: %s",
				chatID, userID, html.EscapeString(msg.Chat.Type)))
			return
		case "/help", "/start":
			if !isPrivate {
				return
			}
			if !telegramUserAllowed(cfg, userID) {
				t.reply(client, chatID, "You are not authorized to use this bot.")
				return
			}
			t.reply(client, chatID, telegramHelpText())
			return
		}
		if !isPrivate {
			if cmd == "/change" || cmd == "/changepassword" || cmd == "/cancel" {
				t.reply(client, chatID, "Please use /change in a private chat with me. WiFi password changes are not accepted in groups.")
			}
			return
		}
		if !telegramUserAllowed(cfg, userID) {
			t.reply(client, chatID, "You are not authorized to use this bot.")
			return
		}
		switch cmd {
		case "/change", "/changepassword":
			t.beginChangeFlow(client, chatID, userID)
		case "/cancel":
			t.cancelFlow(client, chatID, userID)
		default:
			// A message starting with "/" may be an app/WiFi password or SSID
			// selection while a flow is active, so only intercept known
			// commands and otherwise pass it to the flow.
			if t.hasFlow(chatID, userID) {
				t.handleFlowMessage(client, cfg, msg, raw, text)
				return
			}
			t.reply(client, chatID, "Unknown command. Send /change to change a WiFi password or /help for help.")
		}
		return
	}

	// Non-command messages are only used inside a private-chat flow.
	if !isPrivate || !telegramUserAllowed(cfg, userID) {
		return
	}
	t.handleFlowMessage(client, cfg, msg, raw, text)
}

func (t *telegramService) hasFlow(chatID, userID int64) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	f := t.flows[chatID]
	return f != nil && f.UserID == userID
}

func (t *telegramService) beginChangeFlow(client *tgClient, chatID, userID int64) {
	now := time.Now()
	t.mu.Lock()
	if f, ok := t.flows[chatID]; ok && now.Before(f.Expires) {
		t.mu.Unlock()
		t.reply(client, chatID, "A password change is already in progress. Send /cancel to abort it first.")
		return
	}
	if len(t.flows) >= telegramMaxFlows {
		// Evict the flow that expires soonest to keep memory bounded.
		var oldestChat int64
		var oldest time.Time
		for id, f := range t.flows {
			if oldestChat == 0 || f.Expires.Before(oldest) {
				oldestChat, oldest = id, f.Expires
			}
		}
		delete(t.flows, oldestChat)
	}
	t.flows[chatID] = &telegramFlow{
		UserID: userID, ChatID: chatID, Stage: flowAwaitAppPassword,
		Expires: now.Add(5 * time.Minute),
	}
	t.mu.Unlock()
	promptID := t.replyWithKeyboard(client, chatID, "🔐 Please send your <b>app password</b> to continue.\n\nIt will be used once for this request and is not stored. Send /cancel to abort.", nil)
	if promptID > 0 {
		t.mu.Lock()
		if f := t.flows[chatID]; f != nil && f.UserID == userID && f.Stage == flowAwaitAppPassword {
			f.AuthPromptMessageID = promptID
		}
		t.mu.Unlock()
	}
}

func (t *telegramService) cancelFlow(client *tgClient, chatID, userID int64) {
	t.mu.Lock()
	f, ok := t.flows[chatID]
	matched := ok && f.UserID == userID
	var authPromptID, promptID, confirmID int64
	if matched {
		authPromptID, promptID, confirmID = f.AuthPromptMessageID, f.PromptMessageID, f.ConfirmMessageID
		delete(t.flows, chatID)
	}
	t.mu.Unlock()
	if matched {
		t.deleteTelegramMessage(client, chatID, authPromptID)
		t.clearKeyboard(client, chatID, promptID)
		t.clearKeyboard(client, chatID, confirmID)
		t.reply(client, chatID, "Cancelled.")
	} else {
		t.reply(client, chatID, "Nothing to cancel.")
	}
}

func (t *telegramService) authBlockedLocked(userID int64, now time.Time) (blocked bool, remaining int) {
	entry, ok := t.authFailures[userID]
	if !ok || now.After(entry.reset) {
		if ok {
			delete(t.authFailures, userID)
		}
		return false, telegramMaxAuthFails
	}
	if entry.failures >= telegramMaxAuthFails {
		return true, 0
	}
	return false, telegramMaxAuthFails - entry.failures
}

func (t *telegramService) noteAuthFailureLocked(userID int64, now time.Time) int {
	entry, ok := t.authFailures[userID]
	if !ok || now.After(entry.reset) {
		if len(t.authFailures) > 256 {
			t.authFailures = make(map[int64]*telegramAuthLimit)
		}
		entry = &telegramAuthLimit{reset: now.Add(telegramAuthFailWindow)}
		t.authFailures[userID] = entry
	}
	entry.failures++
	return telegramMaxAuthFails - entry.failures
}

func (t *telegramService) clearAuthFailuresLocked(userID int64) {
	delete(t.authFailures, userID)
}

func (t *telegramService) handleFlowMessage(client *tgClient, cfg store.TelegramSettings, msg *tgMessage, raw, text string) {
	chatID := msg.Chat.ID
	userID := msg.From.ID
	now := time.Now()

	t.mu.Lock()
	flow := t.flows[chatID]
	if flow != nil && (flow.UserID != userID || now.After(flow.Expires)) {
		delete(t.flows, chatID)
		expired := flow.UserID == userID
		flow = nil
		t.mu.Unlock()
		if expired {
			t.reply(client, chatID, "Session expired. Send /change to start again.")
		}
		return
	}
	if flow == nil {
		t.mu.Unlock()
		t.reply(client, chatID, "Send /change to start changing a WiFi password, or /help for commands.")
		return
	}
	stage := flow.Stage
	t.mu.Unlock()

	switch stage {
	case flowAwaitAppPassword:
		// Best-effort removal of the message containing the app password.
		delCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = client.deleteMessage(delCtx, chatID, msg.MessageID)
		cancel()

		t.mu.Lock()
		blocked, _ := t.authBlockedLocked(userID, now)
		if blocked {
			delete(t.flows, chatID)
			t.mu.Unlock()
			t.reply(client, chatID, "Too many incorrect app password attempts. Try again in a few minutes.")
			return
		}
		t.mu.Unlock()

		if !t.srv.store.VerifyAppPassword(raw) {
			t.mu.Lock()
			remaining := t.noteAuthFailureLocked(userID, now)
			if remaining <= 0 {
				delete(t.flows, chatID)
			}
			t.mu.Unlock()
			if remaining <= 0 {
				t.reply(client, chatID, "Incorrect app password. Too many attempts — try again later.")
			} else {
				t.reply(client, chatID, fmt.Sprintf("Incorrect app password. %d attempt(s) left.", remaining))
			}
			return
		}

		t.mu.Lock()
		authPromptID := int64(0)
		if f := t.flows[chatID]; f != nil && f.UserID == userID && f.Stage == flowAwaitAppPassword {
			authPromptID = f.AuthPromptMessageID
			f.AuthPromptMessageID = 0
		}
		t.mu.Unlock()
		t.deleteTelegramMessage(client, chatID, authPromptID)

		refreshMsgID := t.replyWithKeyboard(client, chatID, "🔄 App password accepted. Refreshing all saved devices to get the latest SSIDs…", nil)
		refreshCtx, cancelRefresh := context.WithTimeout(context.Background(), refreshAllTimeout)
		_, failed := t.srv.refreshAllDevices(refreshCtx)
		cancelRefresh()
		t.deleteTelegramMessage(client, chatID, refreshMsgID)
		now = time.Now()
		choices := t.srv.telegramSSIDChoices()
		if len(choices) == 0 {
			t.mu.Lock()
			delete(t.flows, chatID)
			t.mu.Unlock()
			if failed > 0 {
				t.reply(client, chatID, fmt.Sprintf("Refreshed saved devices, but no reachable device has an enabled, password-protected SSID (%d device(s) could not be refreshed). Check the web app, then send /change again.", failed))
			} else {
				t.reply(client, chatID, "No enabled, password-protected SSIDs are available. Refresh your devices in the web app first, then send /change again.")
			}
			return
		}
		authUntil := now.Add(telegramAuthWindow)
		t.mu.Lock()
		t.clearAuthFailuresLocked(userID)
		if f := t.flows[chatID]; f != nil && f.Stage == flowAwaitAppPassword {
			f.Stage = flowAwaitTargets
			f.AuthUntil = authUntil
			f.Expires = authUntil
			f.Available = choices
		}
		t.mu.Unlock()
		header := "✅ Authorized for 10 minutes.\n\n"
		if failed > 0 {
			header = fmt.Sprintf("⚠️ %d saved device(s) could not be refreshed and were skipped.\n\n", failed) + header
		}
		promptID := t.replyWithKeyboard(client, chatID, header+formatTargetPrompt(choices), targetSelectionKeyboard(choices))
		if promptID > 0 {
			t.mu.Lock()
			if f := t.flows[chatID]; f != nil && f.UserID == userID && f.Stage == flowAwaitTargets {
				f.PromptMessageID = promptID
			}
			t.mu.Unlock()
		}

	case flowAwaitTargets:
		t.mu.Lock()
		flow = t.flows[chatID]
		if flow == nil || flow.UserID != userID || flow.Stage != flowAwaitTargets {
			t.mu.Unlock()
			return
		}
		if now.After(flow.AuthUntil) {
			delete(t.flows, chatID)
			t.mu.Unlock()
			t.reply(client, chatID, "Authorization expired. Send /change to start again.")
			return
		}
		available := append([]telegramSSIDOption(nil), flow.Available...)
		t.mu.Unlock()

		indices, err := parseTargetSelection(text, len(available))
		if err != nil {
			t.reply(client, chatID, "Invalid selection. Tap an SSID button or send /cancel.")
			return
		}
		t.applyTargetSelection(client, chatID, userID, indices)

	case flowAwaitNewPassword:
		t.mu.Lock()
		flow = t.flows[chatID]
		if flow == nil || flow.UserID != userID || flow.Stage != flowAwaitNewPassword {
			t.mu.Unlock()
			return
		}
		if now.After(flow.AuthUntil) {
			delete(t.flows, chatID)
			t.mu.Unlock()
			t.reply(client, chatID, "Authorization expired. Send /change to start again.")
			return
		}
		if err := driver.ValidatePSK(raw); err != nil {
			t.mu.Unlock()
			t.reply(client, chatID, "WiFi password must be 8 to 63 printable ASCII characters. Send it again or /cancel.")
			return
		}
		flow.NewPassword = raw
		flow.Stage = flowAwaitConfirm
		targets := append([]string(nil), flow.Targets...)
		t.mu.Unlock()

		var targetLabels []string
		for _, tgt := range targets {
			targetLabels = append(targetLabels, html.EscapeString(tgt))
		}
		confirmID := t.replyWithKeyboard(client, chatID, fmt.Sprintf(
			"<b>Confirm password change?</b>\nTarget SSID(s): %s\nNew password: <code>%s</code>\n\nTap a button below to confirm or cancel.",
			strings.Join(targetLabels, ", "), html.EscapeString(raw)), confirmKeyboard())
		if confirmID > 0 {
			t.mu.Lock()
			if f := t.flows[chatID]; f != nil && f.UserID == userID && f.Stage == flowAwaitConfirm {
				f.ConfirmMessageID = confirmID
			}
			t.mu.Unlock()
		}

	case flowAwaitConfirm:
		lower := strings.ToLower(text)
		if lower == "no" || lower == "n" {
			t.mu.Lock()
			flow = t.flows[chatID]
			confirmID := int64(0)
			if flow != nil && flow.UserID == userID && flow.Stage == flowAwaitConfirm {
				confirmID = flow.ConfirmMessageID
				delete(t.flows, chatID)
			}
			t.mu.Unlock()
			t.clearKeyboard(client, chatID, confirmID)
			t.reply(client, chatID, "Cancelled.")
			return
		}
		if lower != "yes" && lower != "y" && lower != "confirm" {
			t.reply(client, chatID, "Tap the Yes or Cancel button below, or send /cancel to abort.")
			return
		}
		t.confirmChange(client, chatID, userID)
	}
}

func (t *telegramService) applyTargetSelection(client *tgClient, chatID, userID int64, indices []int) {
	now := time.Now()
	t.mu.Lock()
	flow := t.flows[chatID]
	if flow == nil || flow.UserID != userID || flow.Stage != flowAwaitTargets {
		t.mu.Unlock()
		return
	}
	if now.After(flow.AuthUntil) {
		delete(t.flows, chatID)
		t.mu.Unlock()
		t.reply(client, chatID, "Authorization expired. Send /change to start again.")
		return
	}
	available := append([]telegramSSIDOption(nil), flow.Available...)
	t.mu.Unlock()

	selectedSet := make(map[string]bool)
	var targets []string
	for _, idx := range indices {
		if idx < 0 || idx >= len(available) {
			t.reply(client, chatID, "Invalid selection. Tap an SSID button or send /cancel.")
			return
		}
		name := available[idx].Name
		if !selectedSet[name] {
			selectedSet[name] = true
			targets = append(targets, name)
		}
	}
	if len(targets) == 0 {
		t.reply(client, chatID, "Invalid selection. Tap an SSID button or send /cancel.")
		return
	}
	deviceIDs, deviceNames := t.srv.telegramDevicesForSSIDs(selectedSet)
	if len(deviceIDs) == 0 {
		t.mu.Lock()
		if f := t.flows[chatID]; f != nil && f.UserID == userID && f.Stage == flowAwaitTargets {
			delete(t.flows, chatID)
		}
		t.mu.Unlock()
		t.reply(client, chatID, "No managed devices currently expose the selected SSIDs. Refresh your devices in the web app and send /change again.")
		return
	}
	t.mu.Lock()
	promptID := int64(0)
	updated := false
	if f := t.flows[chatID]; f != nil && f.UserID == userID && f.Stage == flowAwaitTargets {
		promptID = f.PromptMessageID
		f.Stage = flowAwaitNewPassword
		f.Targets = targets
		f.DeviceIDs = deviceIDs
		f.Expires = f.AuthUntil
		updated = true
	}
	t.mu.Unlock()
	if !updated {
		return
	}
	t.clearKeyboard(client, chatID, promptID)

	var targetLabels []string
	for _, tgt := range targets {
		targetLabels = append(targetLabels, html.EscapeString(tgt))
	}
	var devLabels []string
	for _, n := range deviceNames {
		devLabels = append(devLabels, html.EscapeString(n))
	}
	t.reply(client, chatID, fmt.Sprintf(
		"Selected SSID(s): <b>%s</b>\nDevice(s): %s\n\nNow send the new WiFi password (8–63 printable ASCII characters). Send /cancel to abort.",
		strings.Join(targetLabels, ", "), strings.Join(devLabels, ", ")))
}

func (t *telegramService) confirmChange(client *tgClient, chatID, userID int64) {
	now := time.Now()
	// Limit concurrent Telegram-triggered jobs to one.
	select {
	case t.jobSem <- struct{}{}:
	default:
		t.reply(client, chatID, "Another password change is already running. Wait a moment and reply \"yes\" again, or send /cancel.")
		return
	}
	t.mu.Lock()
	flow := t.flows[chatID]
	if flow == nil || flow.UserID != userID || flow.Stage != flowAwaitConfirm || now.After(flow.AuthUntil) {
		if flow != nil && flow.UserID == userID {
			delete(t.flows, chatID)
		}
		t.mu.Unlock()
		<-t.jobSem
		t.reply(client, chatID, "Authorization expired. Send /change to start again.")
		return
	}
	confirmID := flow.ConfirmMessageID
	req := changeParams{
		DeviceIDs: append([]string(nil), flow.DeviceIDs...),
		Mode:      "custom",
		Password:  flow.NewPassword,
		SSIDs:     append([]string(nil), flow.Targets...),
	}
	delete(t.flows, chatID)
	t.mu.Unlock()
	t.deleteTelegramMessage(client, chatID, confirmID)
	applyingID := t.replyWithKeyboard(client, chatID, "Applying password change… I will reply when it finishes.", nil)
	go func() {
		defer func() { <-t.jobSem }()
		t.applyTelegramChange(client, chatID, req, applyingID)
	}()
}

func (t *telegramService) handleCallbackQuery(client *tgClient, cfg store.TelegramSettings, cq *tgCallbackQuery) {
	if cq == nil || cq.From == nil || cq.From.IsBot || cq.Message == nil {
		return
	}
	chatID := cq.Message.Chat.ID
	userID := cq.From.ID
	isPrivate := cq.Message.Chat.Type == "private" ||
		(cq.Message.Chat.Type == "" && chatID == userID)
	if !isPrivate {
		t.answerCallback(client, cq.ID, "Please use /change in a private chat with me.")
		return
	}
	if !telegramUserAllowed(cfg, userID) {
		t.answerCallback(client, cq.ID, "You are not authorized to use this bot.")
		return
	}
	data := strings.TrimSpace(cq.Data)
	switch {
	case strings.HasPrefix(data, tgCallbackSSIDPrefix):
		t.handleSSIDCallback(client, cfg, cq, chatID, userID, strings.TrimPrefix(data, tgCallbackSSIDPrefix))
	case strings.HasPrefix(data, "confirm:"):
		t.handleConfirmCallback(client, cfg, cq, chatID, userID, strings.TrimPrefix(data, "confirm:"))
	default:
		t.answerCallback(client, cq.ID, "Unknown action.")
	}
}

func (t *telegramService) handleSSIDCallback(client *tgClient, _ store.TelegramSettings, cq *tgCallbackQuery, chatID, userID int64, action string) {
	now := time.Now()
	t.mu.Lock()
	flow := t.flows[chatID]
	if flow == nil || flow.UserID != userID || now.After(flow.Expires) {
		if flow != nil && flow.UserID == userID && now.After(flow.Expires) {
			delete(t.flows, chatID)
		}
		t.mu.Unlock()
		t.answerCallback(client, cq.ID, "Session expired. Send /change to start again.")
		return
	}
	if flow.Stage != flowAwaitTargets {
		t.mu.Unlock()
		t.answerCallback(client, cq.ID, "This SSID selection is no longer active.")
		return
	}
	if now.After(flow.AuthUntil) {
		delete(t.flows, chatID)
		t.mu.Unlock()
		t.answerCallback(client, cq.ID, "Authorization expired. Send /change to start again.")
		return
	}

	if action == "cancel" {
		delete(t.flows, chatID)
		t.mu.Unlock()
		t.answerCallback(client, cq.ID, "Cancelled.")
		if err := t.editMessage(client, chatID, cq.Message.MessageID, "Cancelled.", emptyInlineKeyboard()); err != nil {
			t.reply(client, chatID, "Cancelled.")
		}
		return
	}
	idx, err := strconv.Atoi(action)
	if err != nil || idx < 0 || idx >= len(flow.Available) {
		t.mu.Unlock()
		t.answerCallback(client, cq.ID, "Invalid SSID selection.")
		return
	}
	t.mu.Unlock()
	t.answerCallback(client, cq.ID, "")
	t.applyTargetSelection(client, chatID, userID, []int{idx})
}

func (t *telegramService) handleConfirmCallback(client *tgClient, _ store.TelegramSettings, cq *tgCallbackQuery, chatID, userID int64, action string) {
	now := time.Now()
	t.mu.Lock()
	flow := t.flows[chatID]
	if flow == nil || flow.UserID != userID || now.After(flow.Expires) {
		if flow != nil && flow.UserID == userID && now.After(flow.Expires) {
			delete(t.flows, chatID)
		}
		t.mu.Unlock()
		t.answerCallback(client, cq.ID, "Session expired. Send /change to start again.")
		return
	}
	if flow.Stage != flowAwaitConfirm {
		t.mu.Unlock()
		t.answerCallback(client, cq.ID, "This confirmation is no longer active.")
		return
	}
	if now.After(flow.AuthUntil) {
		delete(t.flows, chatID)
		t.mu.Unlock()
		t.answerCallback(client, cq.ID, "Authorization expired. Send /change to start again.")
		return
	}
	t.mu.Unlock()

	switch action {
	case "no":
		t.mu.Lock()
		flow = t.flows[chatID]
		deleted := false
		if flow != nil && flow.UserID == userID && flow.Stage == flowAwaitConfirm {
			delete(t.flows, chatID)
			deleted = true
		}
		t.mu.Unlock()
		if !deleted {
			t.answerCallback(client, cq.ID, "This confirmation is no longer active.")
			return
		}
		t.answerCallback(client, cq.ID, "Cancelled.")
		if err := t.editMessage(client, chatID, cq.Message.MessageID, "Cancelled.", emptyInlineKeyboard()); err != nil {
			t.reply(client, chatID, "Cancelled.")
		}
	case "yes":
		t.answerCallback(client, cq.ID, "Confirmed")
		t.confirmChange(client, chatID, userID)
	default:
		t.answerCallback(client, cq.ID, "Unknown action.")
	}
}

func targetSelectionKeyboard(choices []telegramSSIDOption) tgInlineKeyboardMarkup {
	rows := make([][]tgInlineKeyboardButton, 0, len(choices)+1)
	for i, c := range choices {
		rows = append(rows, []tgInlineKeyboardButton{{
			Text:         truncateButtonLabel(fmt.Sprintf("%d. %s", i+1, c.Name)),
			CallbackData: tgCallbackSSIDPrefix + strconv.Itoa(i),
		}})
	}
	rows = append(rows, []tgInlineKeyboardButton{
		{Text: "Cancel", CallbackData: tgCallbackSSIDCancel},
	})
	return tgInlineKeyboardMarkup{InlineKeyboard: rows}
}

func confirmKeyboard() tgInlineKeyboardMarkup {
	return tgInlineKeyboardMarkup{InlineKeyboard: [][]tgInlineKeyboardButton{{
		{Text: "✅ Yes", CallbackData: tgCallbackConfirmYes},
		{Text: "❌ Cancel", CallbackData: tgCallbackConfirmNo},
	}}}
}

func truncateButtonLabel(label string) string {
	const maxRunes = 60
	runes := []rune(label)
	if len(runes) <= maxRunes {
		return label
	}
	return string(runes[:maxRunes-1]) + "…"
}

func parseTargetSelection(text string, n int) ([]int, error) {
	s := strings.ToLower(strings.TrimSpace(text))
	if s == "all" {
		out := make([]int, n)
		for i := range out {
			out[i] = i
		}
		return out, nil
	}
	fields := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
	if len(fields) == 0 {
		return nil, fmt.Errorf("empty selection")
	}
	seen := make(map[int]bool)
	var out []int
	for _, f := range fields {
		v, err := strconv.Atoi(f)
		if err != nil || v < 1 || v > n {
			return nil, fmt.Errorf("invalid selection")
		}
		if !seen[v-1] {
			seen[v-1] = true
			out = append(out, v-1)
		}
	}
	return out, nil
}

func formatTargetPrompt(choices []telegramSSIDOption) string {
	var b strings.Builder
	b.WriteString("Choose the SSID(s) to change:\n")
	for i, c := range choices {
		meta := strings.Join(c.Bands, " + ")
		if len(c.Devices) > 0 {
			meta += " · " + strings.Join(c.Devices, ", ")
		}
		fmt.Fprintf(&b, "%d. <b>%s</b> — %s\n", i+1, html.EscapeString(c.Name), html.EscapeString(meta))
	}
	b.WriteString("\nTap the SSID button below to choose it.\nSend /cancel to abort.")
	return b.String()
}

func (s *Server) telegramSSIDChoices() []telegramSSIDOption {
	var order []string
	byName := make(map[string]*telegramSSIDOption)
	for _, dev := range s.store.ListDevices() {
		// Devices whose latest refresh failed are skipped so the bot never
		// offers an SSID list from a stale snapshot.
		if dev.LastError != "" {
			continue
		}
		devName := strings.TrimSpace(dev.Name)
		if devName == "" {
			devName = dev.BaseURL
		}
		for _, iface := range dev.Interfaces {
			if !iface.Enabled || !iface.CanChangeKey || iface.SSID == "" {
				continue
			}
			opt, ok := byName[iface.SSID]
			if !ok {
				opt = &telegramSSIDOption{Name: iface.SSID}
				byName[iface.SSID] = opt
				order = append(order, iface.SSID)
			}
			seenBand := false
			for _, b := range opt.Bands {
				if b == iface.Band {
					seenBand = true
					break
				}
			}
			if !seenBand && iface.Band != "" {
				opt.Bands = append(opt.Bands, iface.Band)
			}
			seenDev := false
			for _, d := range opt.Devices {
				if d == devName {
					seenDev = true
					break
				}
			}
			if !seenDev {
				opt.Devices = append(opt.Devices, devName)
			}
		}
	}
	out := make([]telegramSSIDOption, 0, len(order))
	for _, name := range order {
		out = append(out, *byName[name])
	}
	return out
}

func (s *Server) telegramDevicesForSSIDs(selected map[string]bool) (ids []string, names []string) {
	for _, dev := range s.store.ListDevices() {
		if dev.LastError != "" {
			continue
		}
		matched := false
		for _, iface := range dev.Interfaces {
			if iface.Enabled && iface.CanChangeKey && iface.SSID != "" && selected[iface.SSID] {
				matched = true
				break
			}
		}
		if matched {
			ids = append(ids, dev.ID)
			name := strings.TrimSpace(dev.Name)
			if name == "" {
				name = dev.BaseURL
			}
			names = append(names, name)
		}
	}
	return ids, names
}

func (t *telegramService) deleteTelegramMessage(client *tgClient, chatID, messageID int64) {
	if messageID <= 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := client.deleteMessage(ctx, chatID, messageID); err != nil {
		log.Printf("telegram message delete failed: %s", sanitizeTelegramError(err, client.token))
	}
}

func (t *telegramService) applyTelegramChange(client *tgClient, chatID int64, req changeParams, applyingMessageID int64) {
	job, apiErr := t.srv.executeChange(req)
	t.deleteTelegramMessage(client, chatID, applyingMessageID)
	if apiErr != nil {
		t.reply(client, chatID, "Password change failed: "+html.EscapeString(apiErr.Msg))
		return
	}
	// Private confirmation intentionally does not include any passwords; the
	// new passwords are posted only to the configured notification group.
	var lines []string
	lines = append(lines, "<b>WiFi password change finished</b>")
	lines = append(lines, "Status: <b>"+html.EscapeString(statusText(job.Status))+"</b>")
	if len(job.TargetSSIDs) > 0 {
		esc := make([]string, len(job.TargetSSIDs))
		for i, ssid := range job.TargetSSIDs {
			esc[i] = html.EscapeString(ssid)
		}
		lines = append(lines, "SSID(s): "+strings.Join(esc, ", "))
	}
	for _, res := range job.Devices {
		line := "• " + html.EscapeString(res.DeviceName) + " — " + html.EscapeString(statusText(res.Status))
		if res.Status != "success" && res.Message != "" {
			line += ": " + html.EscapeString(res.Message)
		}
		lines = append(lines, line)
	}
	lines = append(lines, "<i>The new password(s) were sent only to the configured notification group.</i>")
	t.reply(client, chatID, strings.Join(lines, "\n"))
}

// ---- Settings API handlers ----

type telegramSettingsView struct {
	Enabled        bool           `json:"enabled"`
	BotTokenSet    bool           `json:"bot_token_set"`
	BotUsername    string         `json:"bot_username,omitempty"`
	GroupChatID    string         `json:"group_chat_id"`
	NotifyGroup    bool           `json:"notify_group"`
	AllowedUserIDs string         `json:"allowed_user_ids"`
	Status         telegramStatus `json:"status"`
}

func (s *Server) telegramSettingsView() telegramSettingsView {
	cfg := s.store.GetTelegramSettings()
	status := s.telegram.Status()
	username := cfg.BotUsername
	if status.Username != "" {
		username = status.Username
	}
	return telegramSettingsView{
		Enabled:        cfg.Enabled,
		BotTokenSet:    cfg.BotToken != "",
		BotUsername:    username,
		GroupChatID:    cfg.GroupChatID,
		NotifyGroup:    cfg.NotifyGroup,
		AllowedUserIDs: strings.Join(cfg.AllowedUserIDs, ", "),
		Status:         status,
	}
}

func (s *Server) handleGetTelegram(w http.ResponseWriter, r *http.Request, _ session) {
	writeJSON(w, http.StatusOK, s.telegramSettingsView())
}

func parseTelegramAllowedIDs(raw string) ([]string, error) {
	fields := strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
	seen := make(map[string]bool)
	var out []string
	for _, f := range fields {
		id, err := strconv.ParseInt(f, 10, 64)
		if err != nil || id <= 0 {
			return nil, fmt.Errorf("Telegram user IDs must be positive numbers separated by commas (invalid: %q)", f)
		}
		norm := strconv.FormatInt(id, 10)
		if !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	return out, nil
}

func (s *Server) handleSaveTelegram(w http.ResponseWriter, r *http.Request, _ session) {
	var req struct {
		Enabled        bool   `json:"enabled"`
		BotToken       string `json:"bot_token"`
		GroupChatID    string `json:"group_chat_id"`
		NotifyGroup    bool   `json:"notify_group"`
		AllowedUserIDs string `json:"allowed_user_ids"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	token := strings.TrimSpace(req.BotToken)
	if token != "" {
		if strings.ContainsAny(token, " \t\r\n") || !strings.Contains(token, ":") {
			writeError(w, http.StatusBadRequest, "Bot token format looks invalid (expected the token from @BotFather)")
			return
		}
	}
	groupID := strings.TrimSpace(req.GroupChatID)
	if groupID != "" && !validTelegramGroupChatID(groupID) {
		writeError(w, http.StatusBadRequest, "Group chat ID must be a negative numeric ID (for example -1001234567890) or @channelusername")
		return
	}
	if req.NotifyGroup && groupID == "" {
		writeError(w, http.StatusBadRequest, "Group chat ID is required when sending new WiFi passwords to the group")
		return
	}
	existing := s.store.GetTelegramSettings()
	if req.Enabled && token == "" && existing.BotToken == "" {
		writeError(w, http.StatusBadRequest, "Bot token is required to enable Telegram integration")
		return
	}
	allowed, err := parseTelegramAllowedIDs(req.AllowedUserIDs)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	cfg := store.TelegramSettings{
		Enabled:        req.Enabled,
		BotToken:       token,
		GroupChatID:    groupID,
		NotifyGroup:    req.NotifyGroup,
		AllowedUserIDs: allowed,
	}
	if err := s.store.SaveTelegramSettings(cfg); err != nil {
		writeError(w, http.StatusInternalServerError, "Could not save Telegram settings: "+err.Error())
		return
	}
	s.telegram.Reload()
	writeJSON(w, http.StatusOK, s.telegramSettingsView())
}

func (s *Server) handleTestTelegram(w http.ResponseWriter, r *http.Request, _ session) {
	cfg := s.store.GetTelegramSettings()
	if cfg.BotToken == "" {
		writeError(w, http.StatusBadRequest, "Save a bot token first")
		return
	}
	if strings.TrimSpace(cfg.GroupChatID) == "" {
		writeError(w, http.StatusBadRequest, "Save a group chat ID first")
		return
	}
	client := newTGClient(s.telegram.apiBase, cfg.BotToken, s.telegram.httpClient)
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	username, err := client.getMe(ctx)
	if err != nil {
		writeError(w, http.StatusBadGateway, "Telegram bot check failed: "+sanitizeTelegramError(err, cfg.BotToken))
		return
	}
	msg := "<b>WiFi Rotator test message</b>\nTelegram group notifications are connected. New WiFi passwords from future jobs will be posted only to this configured group."
	if _, err := client.sendMessage(ctx, telegramChatIDValue(cfg.GroupChatID), msg); err != nil {
		writeError(w, http.StatusBadGateway, "Could not send test message to the group. Make sure the bot is a member of that group and the chat ID is correct. Details: "+sanitizeTelegramError(err, cfg.BotToken))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "bot_username": username, "group_chat_id": cfg.GroupChatID})
}
