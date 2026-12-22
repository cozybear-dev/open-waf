package features

import (
	"slices"
	"strings"
)

var (
	passwordWords = []string{"pass", "password", "passwd", "pwd", "passphrase", "passcode", "otp", "totp", "pin", "wachtwoord", "passwort", "kennwort", "contrasena", "contraseña", "senha", "parola", "mdp", "motdepasse"}
	// How sure we are that a field names the account, the surest first.
	accountWords = [][]string{
		{"username", "userid", "user", "email", "mail", "benutzer", "benutzername", "gebruiker", "gebruikersnaam", "usuario", "utilisateur", "utente", "correo", "courriel"},
		{"login", "log", "account", "uid", "member", "customer", "identifier", "identity", "identifiant", "nick", "nickname", "phone", "telephone", "tel", "mobile"},
	}
	// Names of people, companies and forms are no accounts.
	otherNames   = []string{"form", "first", "last", "middle", "full", "display", "company", "file", "page", "product", "field", "city", "street"}
	afterAccount = []string{"address", "name", "id", "number", "nr", "no", "adres", "naam"}
	buttons      = []string{"login", "log in", "signin", "sign in", "submit", "inloggen", "anmelden", "1", "0", "true", "false", "on", "yes"}
)

var itemWords = []string{"id", "ids", "uid", "uuid", "guid", "nr", "no", "num", "number", "nummer", "key", "code", "slug", "sku", "ref", "page", "p", "pg", "offset", "start", "skip", "cursor", "after"}

var noItems = []string{"valid", "invalid", "paid", "unpaid", "prepaid", "android", "solid", "fluid", "hybrid"}

// ItemName reports whether a parameter is likely to say which one of many is
// asked for: the 7 in ?id=7 or the next page of a list.
func ItemName(name string) bool {
	words := splitName(name)
	if len(words) == 0 {
		return false
	}
	last := words[len(words)-1]
	return slices.Contains(itemWords, last) || (len(last) > 4 && strings.HasSuffix(last, "id") && !secretWords[last] && !slices.Contains(noItems, last))
}

// PasswordName reports whether a field is for a password or a code that takes
// its place.
func PasswordName(name string) bool {
	low, words := strings.ToLower(name), splitName(name)
	return strings.Contains(low, "password") || strings.Contains(low, "passwd") ||
		(len(words) > 0 && slices.Contains(passwordWords, words[len(words)-1]))
}

// AccountName says how likely it is that a field of a sign-in form holds the
// name of the account: 0 if it doesn't, and otherwise the lower the likelier.
func AccountName(name, value string) int {
	words := splitName(name)
	if len(words) == 0 || secretWords[words[len(words)-1]] || slices.Contains(buttons, strings.ToLower(strings.TrimSpace(value))) {
		return 0
	}
	last, before := words[len(words)-1], ""
	if len(words) > 1 {
		before = words[len(words)-2]
	}
	for i, set := range accountWords {
		if slices.Contains(set, last) || (slices.Contains(afterAccount, last) && slices.Contains(set, before)) {
			return i + 1
		}
	}
	if (last == "name" && !slices.Contains(otherNames, before)) || (last == "id" && before == "") {
		return len(accountWords) + 1
	}
	return 0
}
