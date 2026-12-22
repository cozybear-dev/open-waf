package names

import (
	"math"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestWords(t *testing.T) {
	for in, want := range map[string]string{
		"billingAddress_line2": "billing address line 2", "URLPath": "url path", "userID": "user id", "comment_post_ID": "comment post id",
		"g-recaptcha-response": "g recaptcha response", "prénomClient": "prénom client", "": "", "_-.": "", "HTML": "html",
	} {
		if got := strings.Join(Words(in), " "); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// The bar at which the tuner believes the model, see internal/tuner/analyst.go.
const bar = 0.6

// Field names from common web apps. The list was written before the model was
// trained, and nothing was tuned with it.
func TestWebNames(t *testing.T) {
	b, err := os.ReadFile("testdata/web.tsv")
	if err != nil {
		t.Fatal(err)
	}
	strict, found := 0, 0
	for line := range strings.Lines(string(b)) {
		c := strings.Split(strings.TrimSpace(line), "\t")
		if len(c) < 2 || c[0][0] == '#' {
			continue
		}
		if c[1] != Any {
			strict++
			if Guess(c[0]).Holds(c[1]) >= bar {
				found++
			}
		}
	}
	t.Logf("recognised %d of %d", found, strict)
	if found < 100 {
		t.Errorf("recognised only %d of %d", found, strict)
	}
}

// These often look like numbers or single words for weeks, until someone comes
// along who writes them another way. A stricter rule would refuse that person.
// One known miss is house_number, which the model takes for a whole number. See
// TestAMistakeOfTheModel in internal/tuner for what comes of that.
func TestNamesThatMustNotBeTrustedToStayRegular(t *testing.T) {
	for _, n := range []string{"phone", "phone_number", "zip", "postal_code", "billing_postcode", "account_number", "invoice_number", "vat_number", "serial_number", "address2"} {
		if p := Guess(n).Holds(Int); p >= bar {
			t.Errorf("%s: whole number, %.2f", n, p)
		}
	}
	for _, n := range []string{"first_name", "last_name", "name", "username", "city", "company", "title", "comment", "message", "description", "address.city"} {
		if p := Guess(n).Holds(Choice); p >= 0.15 {
			t.Errorf("%s: one of a few words, %.2f", n, p)
		}
	}
}

// It has seen little but English. About other words it had better say nothing
// than something odd.
func TestNoOpinionOnUnknownWords(t *testing.T) {
	wrong := 0
	list := strings.Fields(`toevoeging strasse voornaam achternaam woonplaats opmerking bedrijf omschrijving gebruikersnaam straat vorname nachname bemerkung
		stadt firma beschreibung prenom nom adresse ville commentaire entreprise nombre apellido direccion ciudad comentario empresa cognome indirizzo citta
		messaggio imie nazwisko miasto uwagi fornavn efternavn besked etunimi 用户名 имя`)
	for _, n := range list {
		if o := Guess(n); o.Holds(Int) >= bar || o.Holds(Choice) >= 0.5 {
			t.Logf("%s: %v", n, o)
			wrong++
		}
	}
	if wrong > 1 {
		t.Errorf("a wrong idea of %d of %d names", wrong, len(list))
	}
	if len(Guess("zzqxv")) != 0 || len(Guess("")) != 0 || len(Guess("[]")) != 0 || len(Guess("limit")) == 0 || len(Guess("zzqxv_id")) == 0 {
		t.Error("knows what it can't, or not what it should")
	}
}

func TestOdds(t *testing.T) {
	for _, n := range []string{"limit", "", "[]", "a.b.c", "用户名", strings.Repeat("x", 100_000), "\x00\xff\xfe", "items[].price", "user[address][zip]"} {
		sum := 0.0
		for k, p := range model.Odds(n) {
			if !slices.Contains(Kinds, k) || math.IsNaN(p) || p < 0 {
				t.Errorf("%.20q: %s %v", n, k, p)
			}
			sum += p
		}
		if math.Abs(sum-1) > 1e-6 {
			t.Errorf("%.20q: adds up to %v", n, sum)
		}
	}
	if o := Guess("limit"); o.Holds(Int) < 0.9 || o.Holds(Decimal) != o.Holds(Int) || (Odds{}).Holds(Int) != 0 {
		t.Errorf("%v", o)
	}
	if k, _ := Guess("address.zip").Best(); k != Any {
		t.Errorf("a nested name: %s", k)
	}
}

func TestReadRefusesDamage(t *testing.T) {
	good := model.Write()
	if m, err := Read(good); err != nil || !slices.Equal(m.Weights, model.Weights) || !slices.Equal(m.Known, model.Known) || m.Scale != model.Scale {
		t.Errorf("not the same after writing and reading: %v", err)
	}
	for name, b := range map[string][]byte{"empty": nil, "cut off": good[:len(good)-1], "short": good[:8], "something else": append([]byte("PK\x03\x04"), good[4:]...),
		"huge": append([]byte("own2\xff\x09"), good[6:]...), "none": append([]byte("own2\x00\x09"), good[6:]...), "an older one": append([]byte("own1"), good[4:]...)} {
		if _, err := Read(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func BenchmarkGuess(b *testing.B) {
	for b.Loop() {
		Guess("billing_address.postal_code")
	}
}
