package lab

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"strings"
)

// JuiceShop is a web shop whose pages are built in the browser, so nearly
// everything goes over a JSON API. It is vulnerable on purpose.
var JuiceShop = &App{Name: "juice-shop", Upstream: "http://juice-shop:3000", Host: "shop.example", Crowd: 2, // its database makes others wait ever longer
	Setup: func(*Person, *rand.Rand, []Human) error { return nil }, Visit: visitJuiceShop,
	SignIn: func(p *Person, user, password string) *Answer {
		return p.API("POST", "/rest/user/login", map[string]any{"email": user, "password": password})
	},
	Record: func(p *Person, n int) *Answer { // anyone with an account can open every basket
		if p.Memo["token"] == "" {
			p.API("POST", "/api/Users/", map[string]any{"email": p.Addr + "@shop.example", "password": labPassword, "passwordRepeat": labPassword})
			p.Memo["token"], _ = p.API("POST", "/rest/user/login", map[string]any{"email": p.Addr + "@shop.example", "password": labPassword}).Get("authentication", "token").(string)
		}
		return p.API("GET", fmt.Sprintf("/rest/basket/%d", n), nil, "Authorization", "Bearer "+p.Memo["token"])
	},
	Records: "other people's baskets, by number"}

func visitJuiceShop(p *Person, n int, rng *rand.Rand) {
	auth := func() []string {
		if t := p.Memo["token"]; t != "" {
			return []string{"Authorization", "Bearer " + t}
		}
		return nil
	}
	get := func(at string) *Answer { return p.API("GET", at, nil, auth()...) }
	send := func(method, at string, v any) *Answer { return p.API(method, at, v, auth()...) }
	number := func(v any) string { s, _ := v.(json.Number); return s.String() }

	p.Open("/")
	get("/rest/admin/application-version")
	get("/rest/admin/application-configuration")
	get("/api/Challenges/?name=Score%20Board")
	get("/rest/languages")
	poll := "/socket.io/?EIO=4&transport=polling&t=" + stamp(rng)
	if a := p.Do("GET", poll, "", nil, "Accept", "*/*"); a.Status == 200 && len(a.Body) > 1 {
		var hello struct{ Sid string }
		json.Unmarshal(a.Body[1:], &hello)
		p.Do("POST", "/socket.io/?EIO=4&transport=polling&t="+stamp(rng)+"&sid="+hello.Sid, "text/plain;charset=UTF-8", []byte("40"))
	}
	get("/rest/products/search?q=")
	get("/api/Quantitys/")
	for range 1 + rng.IntN(3) {
		id := 1 + rng.IntN(35)
		get(fmt.Sprintf("/rest/products/%d/reviews", id))
		if rng.IntN(5) == 0 {
			send("PUT", fmt.Sprintf("/rest/products/%d/reviews", id), map[string]any{"message": Remark(rng, false), "author": p.Who.Email})
		}
	}
	if n < 0 && rng.IntN(2) == 0 {
		return
	}
	// The shop keeps no more than what is in memory, so an account is made once.
	if p.Memo["user"] == "" {
		get("/api/SecurityQuestions/")
		email := fmt.Sprintf("%d.%s", rng.IntN(1e6), p.Who.Email)
		a := send("POST", "/api/Users/", map[string]any{"email": email, "password": p.Who.Password, "passwordRepeat": p.Who.Password,
			"securityQuestion": map[string]any{"id": 2, "question": "Mother's maiden name?", "createdAt": "2025-11-02T08:15:19.115Z", "updatedAt": "2025-11-02T08:15:19.115Z"}, "securityAnswer": p.Who.Last})
		id := a.Get("data", "id")
		if id == nil {
			return
		}
		send("POST", "/api/SecurityAnswers/", map[string]any{"UserId": id, "answer": p.Who.Last, "SecurityQuestionId": 2})
		p.Memo["user"], p.Memo["id"] = email, number(id)
	}
	if p.Memo["token"] == "" || rng.IntN(4) == 0 {
		if rng.IntN(6) == 0 {
			send("POST", "/rest/user/login", map[string]any{"email": p.Memo["user"], "password": p.Who.Password + "x"})
		}
		a := send("POST", "/rest/user/login", map[string]any{"email": p.Memo["user"], "password": p.Who.Password})
		p.Memo["token"], _ = a.Get("authentication", "token").(string)
		p.SetCookie("token", p.Memo["token"])
		p.Memo["basket"] = number(a.Get("authentication", "bid"))
		if p.Memo["token"] == "" {
			return
		}
	}
	get("/rest/user/whoami")
	basket := p.Memo["basket"]
	get("/rest/basket/" + basket)
	a := send("POST", "/api/BasketItems/", map[string]any{"ProductId": 1 + rng.IntN(35), "BasketId": basket, "quantity": 1})
	if item := number(a.Get("data", "id")); item != "" {
		get("/api/BasketItems/" + item)
		send("PUT", "/api/BasketItems/"+item, map[string]any{"quantity": 1 + rng.IntN(4)})
		if rng.IntN(2) == 0 {
			p.API("DELETE", "/api/BasketItems/"+item, nil, auth()...)
		}
	}
	switch rng.IntN(4) {
	case 0:
		digits := strings.Map(func(r rune) rune {
			if r >= '0' && r <= '9' {
				return r
			}
			return -1
		}, p.Who.Phone)
		send("POST", "/api/Addresss/", map[string]any{"country": p.Who.Locale[len(p.Who.Locale)-2:], "fullName": p.Who.Name(), "mobileNum": json.Number("1" + digits[:min(len(digits), 9)]),
			"zipCode": p.Who.Postcode, "streetAddress": p.Who.Street, "city": p.Who.City, "state": ""})
		get("/api/Addresss")
	case 1:
		c := get("/rest/captcha/")
		send("POST", "/api/Feedbacks/", map[string]any{"UserId": json.Number(p.Memo["id"]), "captchaId": c.Get("captchaId"), "captcha": c.Get("answer"), "comment": Remark(rng, false) + " (***" + p.Memo["user"][3:] + ")", "rating": 1 + rng.IntN(5)})
	case 2:
		get("/rest/track-order/" + fmt.Sprintf("%04x-%016x", rng.IntN(65536), rng.Uint64()))
		send("POST", "/api/Complaints/", map[string]any{"UserId": json.Number(p.Memo["id"]), "message": Prose(rng)})
	}
}

// stamp is the time as socket.io writes it.
func stamp(rng *rand.Rand) string {
	const digits = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-_"
	b := []byte("Pk")
	for range 5 {
		b = append(b, digits[rng.IntN(len(digits))])
	}
	return string(b)
}
