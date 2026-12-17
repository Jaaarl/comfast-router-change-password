package store

// TelegramSettings holds the encrypted-at-rest Telegram bot configuration.
// BotToken is never serialized directly (the store encrypts it separately).
type TelegramSettings struct {
	Enabled              bool     `json:"enabled"`
	BotToken             string   `json:"-"`
	GroupChatID          string   `json:"group_chat_id,omitempty"`
	NotifyGroup          bool     `json:"notify_group"`
	AllowedUserIDs       []string `json:"allowed_user_ids,omitempty"`
	BotUsername          string   `json:"bot_username,omitempty"`
	LastUpdateID         int64    `json:"last_update_id,omitempty"`
	LastGroupMessageID   int64    `json:"last_group_message_id,omitempty"`
	LastGroupMessageChat string   `json:"last_group_message_chat_id,omitempty"`
}

type diskTelegram struct {
	Enabled              bool     `json:"enabled"`
	BotTokenEnc          string   `json:"bot_token_enc,omitempty"`
	GroupChatID          string   `json:"group_chat_id,omitempty"`
	NotifyGroup          bool     `json:"notify_group"`
	AllowedUserIDs       []string `json:"allowed_user_ids,omitempty"`
	BotUsername          string   `json:"bot_username,omitempty"`
	LastUpdateID         int64    `json:"last_update_id,omitempty"`
	LastGroupMessageID   int64    `json:"last_group_message_id,omitempty"`
	LastGroupMessageChat string   `json:"last_group_message_chat_id,omitempty"`
}

func cloneTelegram(t TelegramSettings) TelegramSettings {
	t.AllowedUserIDs = append([]string(nil), t.AllowedUserIDs...)
	return t
}

// GetTelegramSettings returns a copy of the current Telegram configuration
// including the decrypted token for internal use by the bot service.
func (s *Store) GetTelegramSettings() TelegramSettings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneTelegram(s.telegram)
}

// SaveTelegramSettings persists the non-secret settings and, when cfg.BotToken
// is non-empty, a new bot token. A blank token keeps the existing saved token.
// Changing the token clears runtime state (bot username and update offset)
// because offsets are specific to a bot.
func (s *Store) SaveTelegramSettings(cfg TelegramSettings) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.telegram
	tokenChanged := cfg.BotToken != "" && cfg.BotToken != prev.BotToken
	if cfg.BotToken == "" {
		cfg.BotToken = prev.BotToken
	}
	if tokenChanged {
		cfg.BotUsername = ""
		cfg.LastUpdateID = 0
		cfg.LastGroupMessageID = 0
		cfg.LastGroupMessageChat = ""
	} else {
		cfg.LastUpdateID = prev.LastUpdateID
		cfg.LastGroupMessageID = prev.LastGroupMessageID
		cfg.LastGroupMessageChat = prev.LastGroupMessageChat
		if cfg.BotUsername == "" {
			cfg.BotUsername = prev.BotUsername
		}
	}
	cfg.AllowedUserIDs = append([]string(nil), cfg.AllowedUserIDs...)
	old := s.telegram
	s.telegram = cfg
	if err := s.persistLocked(); err != nil {
		s.telegram = old
		return err
	}
	return nil
}

// UpdateTelegramBotUsername stores the bot username reported by getMe.
func (s *Store) UpdateTelegramBotUsername(username string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.telegram.BotUsername == username {
		return nil
	}
	old := s.telegram.BotUsername
	s.telegram.BotUsername = username
	if err := s.persistLocked(); err != nil {
		s.telegram.BotUsername = old
		return err
	}
	return nil
}

// AdvanceTelegramUpdateID persists the next Telegram update offset. It only
// moves forward so duplicate/late updates cannot rewind the bot.
func (s *Store) AdvanceTelegramUpdateID(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id <= s.telegram.LastUpdateID {
		return nil
	}
	old := s.telegram.LastUpdateID
	s.telegram.LastUpdateID = id
	if err := s.persistLocked(); err != nil {
		s.telegram.LastUpdateID = old
		return err
	}
	return nil
}

// SetTelegramLastGroupMessage remembers the latest password-bearing group
// notification so the next one can delete its predecessor.
func (s *Store) SetTelegramLastGroupMessage(chatID string, messageID int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.telegram.LastGroupMessageID == messageID && s.telegram.LastGroupMessageChat == chatID {
		return nil
	}
	oldID := s.telegram.LastGroupMessageID
	oldChat := s.telegram.LastGroupMessageChat
	s.telegram.LastGroupMessageID = messageID
	s.telegram.LastGroupMessageChat = chatID
	if err := s.persistLocked(); err != nil {
		s.telegram.LastGroupMessageID = oldID
		s.telegram.LastGroupMessageChat = oldChat
		return err
	}
	return nil
}
