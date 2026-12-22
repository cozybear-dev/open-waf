package features

import "testing"

func TestSignInFields(t *testing.T) {
	for name, want := range map[string]bool{
		"password": true, "pwd": true, "wpPassword": true, "user[password]": true, "Passwd": true, "j_password": true, "variables.password": true, "passwordHash": true,
		"otp": true, "pin": true, "wachtwoord": true, "session[passcode]": true,
		"pin_code": false, "passenger": false, "passport_number": false, "pass_type": false, "compass": false, "token": false, "email": false, "": false,
	} {
		if PasswordName(name) != want {
			t.Errorf("%s: %t", name, !want)
		}
	}
	for _, c := range []struct {
		name, value string
		want        int
	}{
		{"username", "ann", 1}, {"user_name", "ann", 1}, {"session[email]", "a@b.c", 1}, {"emailAddress", "a@b.c", 1}, {"_username", "ann", 1},
		{"log", "ann", 2}, {"login", "ann", 2}, {"account_number", "123", 2}, {"customerId", "7", 2}, {"wpName", "ann", 3}, {"id", "7", 3}, {"name", "ann", 3}, {"form_build_id", "x", 0}, {"client_id", "x", 0}, {"firstName", "Ann", 0},
		{"Login", "Login", 0}, {"wpLoginAttempt", "Log in", 0}, {"login", "Sign in", 0}, {"wploginToken", "abc", 0}, {"remember", "1", 0}, {"mail", "on", 0}, {"redirect_to", "/", 0},
	} {
		if got := AccountName(c.name, c.value); got != c.want {
			t.Errorf("%s=%s: %d, want %d", c.name, c.value, got, c.want)
		}
	}
}

func TestItemName(t *testing.T) {
	for name, want := range map[string]bool{
		"id": true, "productId": true, "product_id": true, "orderid": true, "page": true, "p": true, "invoice[number]": true, "offset": true,
		"q": false, "sort": false, "valid": false, "price": false, "utm_source": false, "sessionid": false, "": false,
	} {
		if ItemName(name) != want {
			t.Errorf("%s: %t", name, !want)
		}
	}
}
