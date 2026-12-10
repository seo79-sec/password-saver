package main

import (
	"strings"
	"unicode"
)

// PasswordStrengthInfo is the single, consistent strength verdict shared
// across vault listing, audit counters, and detail inspection (without
// misleading bit-entropy precision).
type PasswordStrengthInfo struct {
	Score int    `json:"score"`
	Label string `json:"label"`
	Tone  string `json:"tone"`
	Weak  bool   `json:"weak"`
}

var commonWeakWords = map[string]struct{}{
	"password": {}, "passwd": {}, "pass": {}, "parol": {}, "пароль": {},
	"qwerty": {}, "qwertyuiop": {}, "asdf": {}, "asdfgh": {}, "zxcv": {}, "zxcvbn": {},
	"йцукен": {}, "фывапр": {}, "ячсмит": {},
	"admin": {}, "administrator": {}, "root": {}, "login": {}, "user": {},
	"welcome": {}, "letmein": {}, "iloveyou": {}, "monkey": {}, "dragon": {},
	"football": {}, "baseball": {}, "master": {}, "shadow": {}, "superman": {},
	"trustno": {}, "secret": {}, "привет": {}, "любовь": {}, "солнце": {},
	"котик": {}, "тест": {}, "test": {}, "sample": {}, "example": {},
	"default": {}, "changeme": {}, "summer": {}, "winter": {}, "spring": {},
	"autumn": {}, "january": {}, "february": {}, "march": {}, "april": {},
	"june": {}, "july": {}, "august": {}, "september": {}, "october": {},
	"november": {}, "december": {}, "monday": {}, "friday": {}, "sunday": {},
	"company": {}, "service": {}, "account": {}, "google": {}, "github": {},
	"yandex": {}, "mail": {}, "bank": {}, "proto": {}, "passwordsaver": {},
	"mtusi": {}, "мтуси": {},
}

var commonWeakSubstrings = []string{
	"password", "qwerty", "asdfgh", "zxcvbn", "йцукен", "пароль",
	"letmein", "welcome", "iloveyou", "changeme", "admin123", "123456",
}

var sequenceAlphabets = []string{
	"abcdefghijklmnopqrstuvwxyz",
	"0123456789",
	"qwertyuiop",
	"asdfghjkl",
	"zxcvbnm",
	"йцукенгшщзхъ",
	"фывапролджэ",
	"ячсмитьбю",
}

func foldLeetRune(r rune) rune {
	switch r {
	case '0':
		return 'o'
	case '1', '!':
		return 'i'
	case '3':
		return 'e'
	case '4', '@':
		return 'a'
	case '5', '$':
		return 's'
	case '7':
		return 't'
	default:
		return unicode.ToLower(r)
	}
}

func hasRepeatedRunOrChunk(runes []rune) bool {
	n := len(runes)
	run := 1
	for i := 1; i < n; i++ {
		if runes[i] == runes[i-1] {
			run++
			if run >= 4 {
				return true
			}
		} else {
			run = 1
		}
	}
	// Check repeated short chunk covering at least 75% of the password (e.g. abcabcabc, 12121212).
	for period := 1; period <= 4 && period*2 <= n; period++ {
		matches := 0
		for i := period; i < n; i++ {
			if runes[i] == runes[i%period] {
				matches++
			}
		}
		if float64(matches+period)/float64(n) >= 0.75 {
			return true
		}
	}
	return false
}

func maxSequenceRunLen(lowerRunes []rune) int {
	n := len(lowerRunes)
	if n < 4 {
		return 0
	}
	best := 0
	for _, alpha := range sequenceAlphabets {
		ar := []rune(alpha)
		pos := make(map[rune]int, len(ar))
		for i, r := range ar {
			pos[r] = i
		}
		asc, desc := 1, 1
		for i := 1; i < n; i++ {
			pPrev, ok1 := pos[lowerRunes[i-1]]
			pCur, ok2 := pos[lowerRunes[i]]
			if ok1 && ok2 && pCur == pPrev+1 {
				asc++
			} else {
				asc = 1
			}
			if ok1 && ok2 && pCur == pPrev-1 {
				desc++
			} else {
				desc = 1
			}
			if asc > best {
				best = asc
			}
			if desc > best {
				best = desc
			}
		}
	}
	return best
}

func makeStrengthInfo(score int) PasswordStrengthInfo {
	switch {
	case score <= 0:
		return PasswordStrengthInfo{Score: 0, Label: "Пустой", Tone: "weak", Weak: true}
	case score == 1:
		return PasswordStrengthInfo{Score: 1, Label: "Слабый", Tone: "weak", Weak: true}
	case score == 2:
		return PasswordStrengthInfo{Score: 2, Label: "Средний", Tone: "fair", Weak: false}
	case score == 3:
		return PasswordStrengthInfo{Score: 3, Label: "Хороший", Tone: "good", Weak: false}
	default:
		return PasswordStrengthInfo{Score: 4, Label: "Надёжный", Tone: "strong", Weak: false}
	}
}

// evaluatePasswordStrength returns one consistent strength verdict accounting
// for length, character variety, common words/templates, keyboard walks, and
// repetition. Keep in sync with frontend/src/ui.js estimatePasswordStrength.
func evaluatePasswordStrength(password string) PasswordStrengthInfo {
	runes := []rune(password)
	n := len(runes)
	if n == 0 {
		return makeStrengthInfo(0)
	}
	if n < 8 {
		return makeStrengthInfo(1)
	}

	var hasLower, hasUpper, hasDigit, hasSymbol bool
	unique := make(map[rune]struct{}, n)
	lowerRunes := make([]rune, n)
	var foldedAll strings.Builder
	var alphaCore strings.Builder
	var foldedAlphaCore strings.Builder

	for i, r := range runes {
		unique[r] = struct{}{}
		lr := unicode.ToLower(r)
		lowerRunes[i] = lr
		fr := foldLeetRune(r)
		foldedAll.WriteRune(fr)

		switch {
		case unicode.IsLower(r):
			hasLower = true
			alphaCore.WriteRune(lr)
			foldedAlphaCore.WriteRune(lr)
		case unicode.IsUpper(r):
			hasUpper = true
			alphaCore.WriteRune(lr)
			foldedAlphaCore.WriteRune(lr)
		case unicode.IsDigit(r):
			hasDigit = true
			if unicode.IsLetter(fr) {
				foldedAlphaCore.WriteRune(fr)
			}
		case unicode.IsSpace(r):
			// separator
		default:
			hasSymbol = true
			if unicode.IsLetter(fr) {
				foldedAlphaCore.WriteRune(fr)
			}
		}
	}

	if len(unique) <= 4 {
		return makeStrengthInfo(1)
	}

	classes := 0
	if hasLower {
		classes++
	}
	if hasUpper {
		classes++
	}
	if hasDigit {
		classes++
	}
	if hasSymbol {
		classes++
	}

	// Check if the entire alphabetic core (raw or l33t-folded) is a common word.
	core := alphaCore.String()
	foldedCore := foldedAlphaCore.String()
	if _, ok := commonWeakWords[core]; ok {
		return makeStrengthInfo(1)
	}
	if _, ok := commonWeakWords[foldedCore]; ok {
		return makeStrengthInfo(1)
	}
	if core == "" && n < 14 {
		return makeStrengthInfo(1)
	}

	// Count distinct non-common word tokens separated by delimiters for passphrase recognition.
	tokenSet := make(map[string]struct{})
	for _, tok := range strings.FieldsFunc(strings.ToLower(password), func(r rune) bool {
		return !unicode.IsLetter(r)
	}) {
		if len([]rune(tok)) >= 3 {
			if _, common := commonWeakWords[tok]; !common {
				tokenSet[tok] = struct{}{}
			}
		}
	}
	distinctWords := len(tokenSet)

	hasRepetition := hasRepeatedRunOrChunk(runes) || float64(len(unique))/float64(n) < 0.45
	seqLen := maxSequenceRunLen(lowerRunes)

	// Base score from length and character classes.
	score := 1
	switch {
	case distinctWords >= 4 && n >= 20 && !hasRepetition:
		score = 4
	case distinctWords >= 3 && n >= 18 && classes >= 3 && !hasRepetition:
		score = 4
	case n >= 16 && classes >= 3:
		score = 4
	case n >= 14 && classes >= 4 && len(unique) >= 10:
		score = 4
	case n >= 12 && classes >= 3:
		score = 3
	case n >= 10 && classes >= 3:
		score = 2
	case n >= 12 && classes >= 2:
		score = 2
	case n >= 8 && classes >= 2:
		score = 2
	default:
		score = 1
	}

	// Penalize single-class passwords.
	if classes <= 1 {
		if n < 16 {
			score = min(score, 1)
		} else if n < 24 {
			score = min(score, 2)
		} else {
			score = min(score, 3)
		}
	}

	// Penalize repetition and keyboard/alphabet sequences.
	if hasRepetition {
		score -= 2
	}
	if seqLen >= 4 {
		if float64(seqLen)/float64(n) >= 0.5 {
			score = min(score, 1)
		} else {
			score--
		}
	}

	// Penalize embedded common words/templates.
	foldedStr := foldedAll.String()
	for _, sub := range commonWeakSubstrings {
		if strings.Contains(foldedStr, sub) {
			if float64(len([]rune(sub)))/float64(n) >= 0.45 {
				score -= 2
			} else {
				score--
			}
			break
		}
	}

	if n < 10 && classes < 3 {
		score = min(score, 1)
	}
	if score < 1 {
		score = 1
	}
	if score > 4 {
		score = 4
	}
	return makeStrengthInfo(score)
}
