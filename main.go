// AWGProxy Control — значок в строке меню (Mac) / в трее (Windows) для AWGProxy.
// Показывает, идёт ли трафик через Армению, включает и выключает VPN, держит его
// включённым в любой сети («сторож»), переключает серверы и собирает отчёт.
// Ключи из конфигов никогда не показываются и не попадают в отчёт.
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"awgproxy-control/tray"
)

// version подставляется при сборке: -ldflags "-X main.version=1.2.3"
var version = "dev"

// ---------- настройки ----------

type Settings struct {
	Guard        bool   `json:"guard"`
	StrictOff    bool   `json:"strict_off"` // строгий режим включён по умолчанию; true — пользователь его выключил
	NoAutoUpdate bool   `json:"no_auto_update"`
	Pin          string `json:"pin"` // закреплённый сервер: компьютер ходит только через него, на другие сам не переходит
}

var (
	settings   Settings
	settingsMu sync.Mutex
)

func configDir() string {
	d, err := os.UserConfigDir()
	if err != nil {
		d = os.TempDir()
	}
	d = filepath.Join(d, "AWGProxyControl")
	_ = os.MkdirAll(d, 0o700)
	return d
}

func loadSettings() {
	b, err := os.ReadFile(filepath.Join(configDir(), "settings.json"))
	if err == nil {
		_ = json.Unmarshal(b, &settings)
	}
}

func saveSettings() {
	settingsMu.Lock()
	b, _ := json.MarshalIndent(settings, "", "  ")
	settingsMu.Unlock()
	_ = os.WriteFile(filepath.Join(configDir(), "settings.json"), b, 0o600)
}

func guardOn() bool {
	settingsMu.Lock()
	defer settingsMu.Unlock()
	return settings.Guard
}

func autoUpdateOn() bool {
	settingsMu.Lock()
	defer settingsMu.Unlock()
	return !settings.NoAutoUpdate
}

func setAutoUpdate(on bool) {
	settingsMu.Lock()
	settings.NoAutoUpdate = !on
	settingsMu.Unlock()
	saveSettings()
}

func quitApp() { connLog("выход из приложения"); tray.Quit() }

// pinned — имя закреплённого сервера ("" — не закреплён).
func pinned() string {
	settingsMu.Lock()
	defer settingsMu.Unlock()
	return settings.Pin
}

func setPin(name string) {
	settingsMu.Lock()
	settings.Pin = name
	settingsMu.Unlock()
	saveSettings()
}

// strictWanted — строгий режим должен быть включён (по умолчанию да, пока пользователь сам его не выключил).
func strictWanted() bool {
	if !killSwitchSupported() {
		return false
	}
	settingsMu.Lock()
	defer settingsMu.Unlock()
	return !settings.StrictOff
}

func setStrictOff(off bool) {
	settingsMu.Lock()
	settings.StrictOff = off
	settingsMu.Unlock()
	saveSettings()
}

func setGuard(on bool) {
	settingsMu.Lock()
	settings.Guard = on
	settingsMu.Unlock()
	saveSettings()
}

// ---------- состояние ----------

type Status struct {
	TunnelRunning bool
	TunnelIP      string
	TunnelPlace   string
	DirectIP      string
	DirectPlace   string
	ProxyOn       bool
	ProxyDetail   string
	Profile       string
	Checked       time.Time
}

var (
	stMu    sync.Mutex
	st      Status
	busy    atomic.Bool // идёт переключение / включение — сторож ждёт
	infoMu  sync.Mutex
	infoMsg string
)

func setInfo(s string) {
	infoMu.Lock()
	infoMsg = s
	infoMu.Unlock()
	if s != "" {
		log.Println("info:", s)
	}
	updateMenu()
}

func getStatus() Status {
	stMu.Lock()
	defer stMu.Unlock()
	return st
}

// refresh проверяет туннель, прокси и IP и обновляет меню.
func refresh() Status {
	s := Status{Checked: time.Now()}
	s.TunnelRunning = tunnelRunning()
	s.ProxyOn, s.ProxyDetail = proxyState()
	s.Profile = activeProfile()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if s.TunnelRunning {
			s.TunnelIP = tunnelIP(6 * time.Second)
			s.TunnelPlace = placeOf(s.TunnelIP, true)
		}
	}()
	go func() {
		defer wg.Done()
		s.DirectIP = publicIP(false)
		s.DirectPlace = placeOf(s.DirectIP, false)
	}()
	wg.Wait()
	stMu.Lock()
	st = s
	stMu.Unlock()
	logState(s)
	updateMenu()
	return s
}

var (
	lastState   string
	lastStateMu sync.Mutex
)

// logState пишет в журнал каждую смену состояния: что включено, через какой сервер, какие IP.
func logState(s Status) {
	var st string
	switch {
	case s.TunnelRunning && s.TunnelIP != "" && s.ProxyOn:
		st = fmt.Sprintf("● VPN работает: сервер %s, IP через туннель %s, прокси включён", orDash(s.Profile), s.TunnelIP)
	case s.TunnelRunning && s.TunnelIP != "" && !s.ProxyOn:
		st = fmt.Sprintf("◐ туннель к %s работает (IP %s), но системный прокси ВЫКЛЮЧЕН — программы идут напрямую", orDash(s.Profile), s.TunnelIP)
	case s.TunnelRunning && s.TunnelIP == "":
		st = fmt.Sprintf("✕ туннель к %s запущен, но через него нет ответа (прокси %s)", orDash(s.Profile), map[bool]string{true: "включён", false: "выключен"}[s.ProxyOn])
	case !s.TunnelRunning && s.ProxyOn:
		st = "✕ прокси включён, а туннель остановлен — интернета нет"
	default:
		st = "○ VPN выключен — всё напрямую"
	}
	lastStateMu.Lock()
	changed := st != lastState
	lastState = st
	lastStateMu.Unlock()
	if changed {
		connLog("СОСТОЯНИЕ: %s; напрямую: %s; сторож: %s; строгий режим: %s; закреплён: %s",
			st, orDash(s.DirectIP), map[bool]string{true: "вкл", false: "выкл"}[guardOn()],
			strictText(), orDash(pinned()))
	}
}

// ---------- меню ----------

var (
	mStatus, mDirect, mInfo        *tray.MenuItem
	mOn, mOff, mGuard, mServer     *tray.MenuItem
	mSpeed, mSpeedT, mSpeedD       *tray.MenuItem
	mDiag, mFolder, mSetup, mLogin *tray.MenuItem
	mQuit, mUpdate, mAutoUpd       *tray.MenuItem
	mKill, mBypass, mPin           *tray.MenuItem
	profileItems                   = map[string]*tray.MenuItem{}
	menuReady                      atomic.Bool
	menuMu                         sync.Mutex
)

func vpnOn(s Status) bool { return s.TunnelRunning || s.ProxyOn }

func updateMenu() {
	if !menuReady.Load() {
		return
	}
	menuMu.Lock()
	defer menuMu.Unlock()
	s := getStatus()
	infoMu.Lock()
	info := infoMsg
	infoMu.Unlock()

	var icon []byte
	switch {
	case busy.Load() && busyWhat != "":
		mStatus.SetTitle("… " + busyWhat)
		icon = iconYellow
	case s.Checked.IsZero():
		mStatus.SetTitle("Проверяю…")
		icon = iconGray
	case s.TunnelRunning && s.TunnelIP != "" && s.ProxyOn:
		mStatus.SetTitle("● Через Армению: " + s.TunnelIP + place(s.TunnelPlace))
		icon = iconGreen
	case s.TunnelRunning && s.TunnelIP != "" && !s.ProxyOn:
		mStatus.SetTitle("◐ Туннель работает, но системный прокси выключен")
		icon = iconYellow
	case s.TunnelRunning && s.TunnelIP == "":
		mStatus.SetTitle("✕ Туннель запущен, но сервер не отвечает")
		icon = iconRed
	case !s.TunnelRunning && s.ProxyOn:
		mStatus.SetTitle("✕ Прокси включён, а туннель остановлен — нет интернета")
		icon = iconRed
	default:
		mStatus.SetTitle("○ VPN выключен — всё идёт напрямую")
		icon = iconGray
	}
	tray.SetIcon(icon)
	if s.DirectIP != "" {
		mDirect.SetTitle("Напрямую: " + s.DirectIP + place(s.DirectPlace))
	} else if !s.Checked.IsZero() {
		mDirect.SetTitle("Напрямую: нет ответа")
	}
	tip := "AWGProxy"
	if s.TunnelIP != "" {
		tip += " — " + s.TunnelIP
	}
	tray.SetTooltip(tip)
	if info != "" {
		mInfo.SetTitle(info)
		mInfo.Show()
	} else {
		mInfo.Hide()
	}
	// отдельные пункты «Включить» и «Выключить»; пока идёт действие — оба недоступны
	if busy.Load() {
		mOn.Disable()
		mOff.Disable()
	} else {
		if vpnOn(s) && s.TunnelIP != "" && s.ProxyOn {
			mOn.Disable()
		} else {
			mOn.Enable()
		}
		if vpnOn(s) {
			mOff.Enable()
		} else {
			mOff.Disable()
		}
	}
	if speedBusy.Load() {
		mSpeed.Disable()
	} else {
		mSpeed.Enable()
	}
	speedMu.Lock()
	t, d := speedTunnel, speedDirect
	speedMu.Unlock()
	if t != "" {
		mSpeedT.SetTitle("Через Армению: " + t)
		mSpeedT.Show()
	}
	if d != "" {
		mSpeedD.SetTitle("Напрямую: " + d)
		mSpeedD.Show()
	}
	updateMonitorMenu()
	if guardOn() {
		mGuard.Check()
	} else {
		mGuard.Uncheck()
	}
	if mPin != nil {
		if p := pinned(); p != "" {
			mPin.Check()
			mPin.SetTitle("Только через «" + profileTitle(p) + "» (закреплено)")
		} else {
			mPin.Uncheck()
			mPin.SetTitle("Только через этот сервер (закрепить)")
		}
	}
	if mKill != nil {
		if strictArmed() {
			mKill.Check()
		} else {
			mKill.Uncheck()
		}
		if ksBusy.Load() {
			mKill.Disable()
		} else {
			mKill.Enable()
		}
		if killSwitchActive() {
			mDirect.SetTitle("Напрямую: закрыто (строгий режим)")
		}
	}
	for name, it := range profileItems {
		if name == s.Profile {
			it.Check()
		} else {
			it.Uncheck()
		}
	}
	if availableVersion != "" {
		mUpdate.SetTitle("Обновить до версии " + availableVersion)
	} else {
		mUpdate.SetTitle("Версия " + version + " — проверить обновления")
	}
	if autoUpdateOn() {
		mAutoUpd.Check()
	} else {
		mAutoUpd.Uncheck()
	}
	if mSetup != nil {
		if needsSetup() {
			mSetup.Show()
		} else {
			mSetup.Hide()
		}
	}
}

func place(p string) string {
	if p == "" {
		return ""
	}
	return " · " + p
}

func onReady() {
	tray.SetIcon(iconGray)
	tray.SetTooltip("AWGProxy")
	mStatus = tray.AddMenuItem("Проверяю…", "")
	mStatus.Disable()
	mDirect = tray.AddMenuItem("Напрямую: …", "")
	mDirect.Disable()
	mInfo = tray.AddMenuItem("", "")
	mInfo.Disable()
	mInfo.Hide()
	tray.AddSeparator()
	mOn = tray.AddMenuItem("Включить VPN", "Запустить туннель и включить системный прокси")
	mOff = tray.AddMenuItem("Выключить VPN", "Остановить туннель и выключить системный прокси")
	mGuard = tray.AddMenuItemCheckbox("Всегда через Армению (сторож)",
		"В любой сети сам включает прокси и перезапускает туннель", guardOn())
	if killSwitchSupported() {
		mKill = tray.AddMenuItemCheckbox("Строгий режим: обрыв VPN — без интернета",
			"Пока VPN работает, ничего не закрывает. Если туннель оборвался — интернет мимо туннеля закрыт до восстановления", strictArmed())
	}
	mPin = tray.AddMenuItemCheckbox("Только через этот сервер (закрепить)",
		"Компьютер ходит только через выбранный сервер; на другие сам не переходит", pinned() != "")
	mServer = tray.AddMenuItem("Сервер", "")
	mSpeed = tray.AddMenuItem("Тест скорости", "Скорость и пинг через Армению и напрямую")
	mSpeedT = tray.AddMenuItem("", "")
	mSpeedT.Disable()
	mSpeedT.Hide()
	mSpeedD = tray.AddMenuItem("", "")
	mSpeedD.Disable()
	mSpeedD.Hide()
	addMonitorMenu()
	for _, p := range listProfiles() {
		it := mServer.AddSubMenuItemCheckbox(profileTitle(p), "", false)
		profileItems[p] = it
		go func(name string, it *tray.MenuItem) {
			for range it.ClickedCh {
				go switchProfile(name)
			}
		}(p, it)
	}
	if len(profileItems) == 0 {
		it := mServer.AddSubMenuItem("Профилей нет", "")
		it.Disable()
	}
	tray.AddSeparator()
	mDiag = tray.AddMenuItem("Проверить и скопировать отчёт", "Отчёт без ключей — можно прислать Claude")
	if killSwitchSupported() {
		mBypass = tray.AddMenuItem("Кто ходит мимо Армении?", "Программы, которые сейчас соединяются с интернетом напрямую")
	}
	mFolder = tray.AddMenuItem("Открыть папку профилей", "")
	if setupSupported() {
		mSetup = tray.AddMenuItem("Настроить права (один раз, нужен администратор)", "")
		mSetup.Hide()
	}
	mLogin = tray.AddMenuItemCheckbox("Запускать при входе", "", autostartEnabled())
	mUpdate = tray.AddMenuItem("Версия "+version+" — проверить обновления", "")
	mAutoUpd = tray.AddMenuItemCheckbox("Обновлять автоматически", "", autoUpdateOn())
	tray.AddSeparator()
	mQuit = tray.AddMenuItem("Выход (сторож остановится)", "")
	menuReady.Store(true)
	updateMenu()

	go func() {
		for range mOn.ClickedCh {
			go vpnEnable()
		}
	}()
	go func() {
		for range mOff.ClickedCh {
			go vpnDisable()
		}
	}()
	go func() {
		for range mSpeed.ClickedCh {
			connLog("пользователь: тест скорости")
			go speedTest()
		}
	}()
	go func() {
		for range mPin.ClickedCh {
			if pinned() != "" {
				connLog("пользователь: закрепление за %s СНЯТО", pinned())
				setPin("")
				setInfo("Закрепление снято: при сбое сторож может перейти на другой сервер")
			} else if p := activeProfile(); p != "" {
				setPin(p)
				connLog("пользователь: компьютер ЗАКРЕПЛЁН за сервером %s", p)
				setInfo("Закреплено: только через «" + profileTitle(p) + "»")
			}
			updateMenu()
		}
	}()
	go func() {
		for range mGuard.ClickedCh {
			if guardOn() {
				connLog("пользователь: сторож ВЫКЛЮЧЕН")
				setGuard(false)
				setInfo("Сторож выключен")
			} else {
				connLog("пользователь: сторож ВКЛЮЧЁН")
				setGuard(true)
				guardTakeover()
				setInfo("Сторож включён: Армения в любой сети")
				go guardPass(true)
			}
		}
	}()
	if mKill != nil {
		go func() {
			for range mKill.ClickedCh {
				go toggleKillSwitch()
			}
		}()
		go func() {
			for range mBypass.ClickedCh {
				go func() {
					setInfo("Проверяю соединения программ…")
					r := bypassCheck()
					path := filepath.Join(configDir(), "bypass.txt")
					_ = os.WriteFile(path, []byte(r), 0o600)
					setInfo("Готово: список в bypass.txt")
					showFile(path)
				}()
			}
		}()
	}
	go func() {
		for range mDiag.ClickedCh {
			go diagnose()
		}
	}()
	go func() {
		for range mFolder.ClickedCh {
			_ = os.MkdirAll(profilesDir(), 0o700)
			openPath(profilesDir())
		}
	}()
	if mSetup != nil {
		go func() {
			for range mSetup.ClickedCh {
				go func() {
					if err := runSetupElevated(); err != nil {
						setInfo("Настройка прав не запущена: " + err.Error())
						return
					}
					setInfo("Подтвердите запрос Windows «Да»…")
					for i := 0; i < 60 && needsSetup(); i++ {
						time.Sleep(2 * time.Second)
					}
					if needsSetup() {
						setInfo("Права не настроены — нажмите пункт ещё раз")
					} else {
						setInfo("Права настроены")
						reloadProfilesHint()
					}
					refresh()
				}()
			}
		}()
	}
	go func() {
		for range mLogin.ClickedCh {
			on := !autostartEnabled()
			if err := setAutostart(on); err != nil {
				setInfo("Автозапуск: " + err.Error())
			}
			if autostartEnabled() {
				mLogin.Check()
			} else {
				mLogin.Uncheck()
			}
		}
	}()
	go func() {
		for range mUpdate.ClickedCh {
			go checkUpdate(true)
		}
	}()
	go func() {
		for range mAutoUpd.ClickedCh {
			setAutoUpdate(!autoUpdateOn())
			updateMenu()
		}
	}()
	go func() {
		<-mQuit.ClickedCh
		quitApp()
	}()

	go ksRefresh() // новые профили → новые адреса серверов в строгом режиме
	go loop()
	go updateLoop()
	go monitorLoop()
}

var ksBusy atomic.Bool

// strictText — состояние строгого режима для журнала.
func strictText() string {
	switch {
	case killSwitchActive():
		return "БЛОКИРУЕТ (обрыв)"
	case strictArmed():
		return "вкл (ждёт обрыва)"
	}
	return "выкл"
}

// toggleKillSwitch — пункт меню «Строгий режим».
func toggleKillSwitch() {
	if strictArmed() || killSwitchActive() || ksWanted() {
		setStrictOff(true)
		disableKillSwitch()
		return
	}
	setStrictOff(false)
	strictPrompted.Store(false)
	if !guardOn() {
		setGuard(true)
		guardTakeover()
	}
	s := getStatus()
	if s.TunnelIP == "" || !s.ProxyOn {
		setInfo("Включаю VPN, затем строгий режим…")
		go func() {
			vpnEnable()
			strictAuto()
		}()
		return
	}
	enableKillSwitch()
}

var strictPrompted atomic.Bool // пароль администратора уже спрашивали в этом запуске

// strictAuto включает строгий режим сам, как только VPN заработал (по умолчанию режим всегда включён).
func strictAuto() {
	if !strictWanted() || busy.Load() || ksBusy.Load() {
		return
	}
	if ksInstalled() {
		return // уже включён: ждёт обрыва (strictSync)
	}
	if !guardOn() {
		setGuard(true)
		guardTakeover()
		connLog("строгий режим по умолчанию: сторож включён, чтобы поднять VPN")
		go guardPass(true)
	}
	s := getStatus()
	if s.TunnelIP == "" || !s.ProxyOn {
		return // сторож сначала поднимет VPN
	}
	if !ksInstalled() {
		if strictPrompted.Load() {
			return
		}
		strictPrompted.Store(true)
	}
	go enableKillSwitch()
}

func disableKillSwitch() {
	if !ksBusy.CompareAndSwap(false, true) {
		return
	}
	defer func() { ksBusy.Store(false); updateMenu() }()
	updateMenu()
	setInfo("Выключаю строгий режим…")
	if err := setKillSwitch(false); err != nil {
		setInfo("Строгий режим не выключился: " + err.Error())
		return
	}
	connLog("пользователь: строгий режим ВЫКЛЮЧЕН")
	setInfo("Строгий режим выключен (сам больше не включится, пока не включите в меню)")
}

func enableKillSwitch() {
	if !ksBusy.CompareAndSwap(false, true) {
		return
	}
	defer func() { ksBusy.Store(false); updateMenu() }()
	updateMenu()
	s := getStatus()
	if s.TunnelIP == "" || !s.ProxyOn {
		setInfo("Сначала включите VPN и дождитесь зелёного значка — иначе интернет пропадёт")
		return
	}
	if ksInstalled() {
		setInfo("Включаю строгий режим…")
	} else {
		setInfo("Строгий режим: macOS один раз спросит пароль администратора…")
	}
	if err := armKillSwitch(); err != nil {
		if strings.Contains(err.Error(), "отменена") {
			setStrictOff(true)
			setInfo("Строгий режим не включён: установка отменена. Включить — пункт «Строгий режим» в меню")
			return
		}
		setInfo("Строгий режим не включён: " + err.Error())
		return
	}
	connLog("строгий режим ВКЛЮЧЁН — при обрыве VPN интернет мимо туннеля закроется до восстановления")
	if !guardOn() {
		setGuard(true)
		guardTakeover()
		go guardPass(true)
	}
	setInfo("Строгий режим включён: при обрыве VPN интернет закроется до восстановления")
	go refresh()
}

func reloadProfilesHint() {
	if len(profileItems) == 0 && len(listProfiles()) > 0 {
		setInfo("Профили появились — перезапустите приложение, чтобы увидеть их в меню")
	}
}

// ---------- действия ----------

// busyWhat — что сейчас делается (показывается вместо статуса, значок жёлтый).
var busyWhat string

func startBusy(what string) bool {
	if !busy.CompareAndSwap(false, true) {
		return false
	}
	busyWhat = what
	updateMenu()
	return true
}

func endBusy() {
	busyWhat = ""
	busy.Store(false)
	updateMenu()
}

func vpnEnable() {
	if !startBusy("Включаю VPN, жду ответа сервера (до 10 с)…") {
		return
	}
	defer endBusy()
	setInfo("")
	connLog("пользователь: «Включить VPN» (сервер %s, %s)", orDash(activeProfile()), endpointOf(activeConf()))
	if err := startTunnel(); err != nil {
		setInfo("Туннель не запустился: " + err.Error())
		refresh()
		return
	}
	ip := waitTunnel(connectTimeout)
	if ip == "" {
		cur := activeProfile()
		connLog("сервер %s не ответил за 10 с — пробую другие", cur)
		if alt, aip := tryOtherProfiles(cur); alt != "" {
			ip = aip
			setInfo("«" + profileTitle(cur) + "» не ответил — переключил на «" + profileTitle(alt) + "»")
		} else {
			setInfo("Ни один сервер не ответил за 10 с — прокси не включаю, чтобы не пропал интернет")
			refresh()
			return
		}
	}
	if err := setProxy(true); err != nil {
		connLog("включение VPN: прокси не включился: %v", err)
		setInfo("Прокси: " + err.Error())
	} else {
		connLog("включение VPN: готово, IP %s, прокси включён", ip)
		setInfo("Готово: VPN включён, IP " + ip)
	}
	refresh()
}

func vpnDisable() {
	if !startBusy("Выключаю VPN…") {
		return
	}
	defer endBusy()
	connLog("пользователь: «Выключить VPN»")
	setGuard(false)
	setStrictOff(true) // пользователь сам выбрал «напрямую» — строгий режим сам не включится
	ksOff := ""
	if killSwitchActive() || ksWanted() {
		if err := setKillSwitch(false); err != nil {
			setInfo("Строгий режим не выключился: " + err.Error())
			return
		}
		connLog("строгий режим выключен вместе с VPN")
		ksOff = " и строгий режим"
	}
	if err := setProxy(false); err != nil {
		setInfo("Прокси: " + err.Error())
	}
	if err := stopTunnel(); err != nil {
		setInfo("Туннель: " + err.Error())
	} else {
		setInfo("VPN выключен (сторож" + ksOff + " тоже выключен)")
	}
	refresh()
}

// connectTimeout — жёсткий предел ожидания ответа сервера при включении и переключении.
const connectTimeout = 10 * time.Second

// waitTunnel ждёт ответа через туннель не дольше d (каждая проверка укладывается в остаток).
func waitTunnel(d time.Duration) string {
	end := time.Now().Add(d)
	for {
		left := time.Until(end)
		if left < 500*time.Millisecond {
			return ""
		}
		t := left
		if t > 4*time.Second {
			t = 4 * time.Second
		}
		if ip := tunnelIP(t); ip != "" {
			return ip
		}
		if time.Until(end) > time.Second {
			time.Sleep(time.Second)
		}
	}
}

// tryOtherProfiles по очереди пробует остальные профили (по 10 с каждый).
// Возвращает имя ответившего и IP; если никто не ответил — возвращает прежний конфиг.
func tryOtherProfiles(cur string) (string, string) {
	if p := pinned(); p != "" {
		connLog("компьютер закреплён за %s — на другие серверы не переключаю", p)
		return "", ""
	}
	old, err := os.ReadFile(activeConf())
	if err != nil {
		return "", ""
	}
	for _, name := range listProfiles() {
		if name == cur {
			continue
		}
		data, err := os.ReadFile(filepath.Join(profilesDir(), name+".conf"))
		if err != nil {
			continue
		}
		setInfo("Пробую «" + profileTitle(name) + "» (до 10 с)…")
		if os.WriteFile(activeConf(), ensureListeners(data), 0o600) != nil {
			continue
		}
		_ = restartTunnel()
		if ip := waitTunnel(connectTimeout); ip != "" {
			_ = os.WriteFile(activeProfileFile(), []byte(name+"\n"), 0o600)
			ksRefresh()
			connLog("автопереключение на %s — %s", name, ip)
			return name, ip
		}
		connLog("сервер %s тоже не ответил", name)
	}
	_ = os.WriteFile(activeConf(), old, 0o600)
	_ = restartTunnel()
	return "", ""
}

func switchProfile(name string) {
	if p := pinned(); p != "" && p != name {
		connLog("пользователь: попытка переключить на %s — отказ, компьютер закреплён за %s", name, p)
		setInfo("Компьютер закреплён за «" + profileTitle(p) + "». Снимите галочку «Только через…», чтобы сменить сервер")
		updateMenu()
		return
	}
	if !startBusy("Переключаю сервер…") {
		return
	}
	defer endBusy()
	src := filepath.Join(profilesDir(), name+".conf")
	data, err := os.ReadFile(src)
	if err != nil {
		setInfo("Не читается профиль " + name + ": " + err.Error())
		return
	}
	data = ensureListeners(data)
	old, err := os.ReadFile(activeConf())
	if err != nil {
		setInfo("Не читается текущий конфиг: " + err.Error())
		return
	}
	setInfo("Переключаю на «" + profileTitle(name) + "», жду до 10 с…")
	if err := os.WriteFile(activeConf(), data, 0o600); err != nil {
		setInfo("Не записать конфиг: " + err.Error())
		return
	}
	connLog("переключение на сервер %s (%s)", name, endpointOf(src))
	if err := restartTunnel(); err != nil {
		log.Println("restart:", err)
	}
	if ip := waitTunnel(connectTimeout); ip != "" {
		_ = os.WriteFile(activeProfileFile(), []byte(name+"\n"), 0o600)
		ksRefresh()
		connLog("сервер %s ответил: IP %s", name, ip)
		msg := "Сервер: " + profileTitle(name) + " — " + ip
		// выбор сервера = «хочу через него»: если VPN был выключен, включаем системный прокси
		if on, _ := proxyState(); !on {
			if err := setProxy(true); err != nil {
				msg += " (прокси не включился: " + err.Error() + ")"
			} else {
				connLog("выбор сервера %s: VPN был выключен — включил системный прокси", name)
				msg += ", VPN включён"
			}
		}
		setInfo(msg)
	} else {
		_ = os.WriteFile(activeConf(), old, 0o600)
		_ = restartTunnel()
		connLog("сервер %s не ответил за 10 с — вернул прежний конфиг (%s)", name, endpointOf(activeConf()))
		setInfo("«" + profileTitle(name) + "» не ответил за 10 с — вернул прежний сервер")
	}
	refresh()
}

// ensureListeners добавляет в профиль локальные SOCKS 1080 и HTTP 1081, если их нет.
func ensureListeners(b []byte) []byte {
	s := strings.ReplaceAll(string(b), "\r\n", "\n")
	low := strings.ToLower(s)
	if !strings.Contains(low, "[socks5]") {
		s = strings.TrimRight(s, "\n") + "\n\n[Socks5]\nBindAddress = 127.0.0.1:1080\n"
	}
	if !strings.Contains(low, "[http]") {
		s = strings.TrimRight(s, "\n") + "\n\n[http]\nBindAddress = 127.0.0.1:1081\n"
	}
	return []byte(s)
}

// ---------- профили ----------

func listProfiles() []string {
	m, _ := filepath.Glob(filepath.Join(profilesDir(), "*.conf"))
	var out []string
	for _, p := range m {
		out = append(out, strings.TrimSuffix(filepath.Base(p), ".conf"))
	}
	sort.Strings(out)
	return out
}

func activeProfile() string {
	b, err := os.ReadFile(activeProfileFile())
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func endpointOf(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToLower(t), "endpoint") {
			if i := strings.Index(t, "="); i >= 0 {
				return strings.TrimSpace(t[i+1:])
			}
		}
	}
	return ""
}

func profileTitle(name string) string {
	known := map[string]string{
		"m6":      "Армения — Mac mini M6",
		"armenia": "Армения — Mac mini Intel",
		"main":    "Основной",
	}
	t := known[name]
	if t == "" {
		t = name
	}
	if ep := endpointOf(filepath.Join(profilesDir(), name+".conf")); ep != "" {
		if h, _, err := net.SplitHostPort(ep); err == nil {
			ep = h
		}
		t += "  [" + ep + "]"
	}
	return t
}

// ---------- сторож ----------

var tunnelFails, guardRestarts int

// guardFailover — сторож: текущий сервер не отвечает и после перезапуска, переходим на другой.
func guardFailover() {
	cur := activeProfile()
	if !startBusy("«" + profileTitle(cur) + "» не отвечает — пробую другой сервер…") {
		return
	}
	defer endBusy()
	connLog("сторож: %s не отвечает и после перезапуска — пробую другие серверы", cur)
	if alt, ip := tryOtherProfiles(cur); alt != "" {
		setInfo("«" + profileTitle(cur) + "» не отвечал — переключил на «" + profileTitle(alt) + "» (" + ip + ")")
	} else {
		connLog("сторож: другие серверы тоже не отвечают — оставляю %s", cur)
		setInfo("Ни один сервер не отвечает — жду и пробую снова")
	}
	go refresh()
}

// guardPass — одна проверка сторожа. force — проверить, даже если недавно проверяли.
func guardPass(force bool) {
	if !guardOn() || busy.Load() {
		return
	}
	if p := pinned(); p != "" && activeProfile() != p {
		if _, err := os.Stat(filepath.Join(profilesDir(), p+".conf")); err == nil {
			connLog("сторож: активен %s, а компьютер закреплён за %s — возвращаю", orDash(activeProfile()), p)
			switchProfile(p)
			return
		}
	}
	if !tunnelRunning() {
		log.Println("guard: туннель остановлен — запускаю")
		connLog("сторож: туннель был остановлен — запускаю")
		_ = startTunnel()
		time.Sleep(3 * time.Second)
	}
	if on, _ := proxyState(); !on {
		log.Println("guard: прокси выключен — включаю")
		connLog("сторож: системный прокси был выключен — включаю")
		if err := setProxy(true); err != nil {
			log.Println("guard: прокси:", err)
		}
	}
	if tunnelIP(4*time.Second) == "" {
		tunnelFails++
		if tunnelFails >= 2 && hasNetwork() {
			tunnelFails = 0
			if guardRestarts >= 1 && len(listProfiles()) > 1 {
				// перезапуск уже не помог — сервер лёг; пробуем другой (прямую проверку не делаем: в строгом режиме она закрыта)
				guardRestarts = 0
				guardFailover()
				return
			}
			guardRestarts++
			log.Println("guard: туннель не отвечает — перезапуск")
			connLog("сторож: туннель не отвечает — перезапускаю")
			_ = restartTunnel()
		}
	} else {
		tunnelFails = 0
		guardRestarts = 0
	}
}

func netSignature() string {
	ifs, err := net.Interfaces()
	if err != nil {
		return ""
	}
	var parts []string
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			s := a.String()
			if strings.HasPrefix(s, "fe80") || strings.HasPrefix(s, "169.254") {
				continue
			}
			parts = append(parts, i.Name+"="+s)
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

func hasNetwork() bool { return netSignature() != "" }

func loop() {
	refresh()
	strictAuto()
	if guardOn() {
		guardTakeover()
		guardPass(true)
		refresh()
	}
	strictAuto()
	sig := netSignature()
	last := time.Now()
	t := time.NewTicker(5 * time.Second)
	prevTick := time.Now()
	for range t.C {
		if gap := time.Since(prevTick); gap > 30*time.Second {
			connLog("компьютер спал или был занят ~%s (проверки не шли)", fmtDur(gap))
		}
		prevTick = time.Now()
		ns := netSignature()
		changed := ns != sig
		if changed {
			log.Println("сеть изменилась")
			connLog("СЕТЬ изменилась: было [%s] → стало [%s]", orDash(sig), orDash(ns))
			sig = ns
			time.Sleep(3 * time.Second) // дать сети подняться
		}
		if changed || time.Since(last) >= 30*time.Second {
			last = time.Now()
			if guardOn() {
				guardPass(changed)
			}
			if !busy.Load() {
				refresh()
			}
			strictAuto()
		}
	}
}

// ---------- отчёт ----------

func diagnose() {
	setInfo("Собираю отчёт…")
	s := refresh()
	var b strings.Builder
	fmt.Fprintf(&b, "AWGProxy Control %s — отчёт %s\n", version, time.Now().Format("2006-01-02 15:04:05"))
	host, _ := os.Hostname()
	fmt.Fprintf(&b, "Компьютер: %s (%s)\n", host, platformName())
	fmt.Fprintf(&b, "Туннель: %v\n", map[bool]string{true: "запущен", false: "остановлен"}[s.TunnelRunning])
	fmt.Fprintf(&b, "IP через туннель: %s%s\n", orDash(s.TunnelIP), place(s.TunnelPlace))
	fmt.Fprintf(&b, "IP напрямую: %s%s\n", orDash(s.DirectIP), place(s.DirectPlace))
	fmt.Fprintf(&b, "Системный прокси: %s\n", s.ProxyDetail)
	fmt.Fprintf(&b, "Сторож: %v\n", map[bool]string{true: "включён", false: "выключен"}[guardOn()])
	b.WriteString(killSwitchDiag())
	fmt.Fprintf(&b, "Активный профиль: %s; Endpoint в рабочем конфиге: %s\n", orDash(s.Profile), orDash(endpointOf(activeConf())))
	fmt.Fprintf(&b, "Профили: %s\n", strings.Join(listProfiles(), ", "))
	fmt.Fprintf(&b, "Сети: %s\n", netSignature())
	speedMu.Lock()
	fmt.Fprintf(&b, "Последний тест скорости: через Армению %s; напрямую %s\n", orDash(speedTunnel), orDash(speedDirect))
	speedMu.Unlock()
	b.WriteString("\n--- система ---\n")
	b.WriteString(platformDiag())
	b.WriteString(monitorReport())
	b.WriteString("\n--- журнал приложения (последние строки) ---\n")
	b.WriteString(tailFile(filepath.Join(configDir(), "control.log"), 25))
	report := redact(b.String())
	path := filepath.Join(configDir(), "report.txt")
	_ = os.WriteFile(path, []byte(report), 0o600)
	if err := copyToClipboard(report); err != nil {
		setInfo("Отчёт сохранён (в буфер не скопирован): " + path)
	} else {
		setInfo("Отчёт скопирован в буфер обмена — вставьте его Claude")
	}
	showFile(path)
}

// redact убирает из текста строки с ключами на всякий случай.
func redact(s string) string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		l := strings.ToLower(line)
		if strings.Contains(l, "privatekey") || strings.Contains(l, "presharedkey") || strings.Contains(l, "headerprotectionkey") {
			out = append(out, "[строка с ключом скрыта]")
			continue
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func tailFile(path string, n int) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return "(нет)\n"
	}
	lines := strings.Split(strings.TrimRight(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n") + "\n"
}

// ---------- запуск ----------

func main() {
	if len(os.Args) > 1 && os.Args[1] == "--setup" {
		f, _ := os.OpenFile(filepath.Join(os.TempDir(), "awgproxy-control-setup.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if f != nil {
			log.SetOutput(f)
		}
		if err := adminSetup(); err != nil {
			log.Println("setup:", err)
			os.Exit(1)
		}
		log.Println("setup: готово")
		return
	}
	lf, err := os.OpenFile(filepath.Join(configDir(), "control.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err == nil {
		if fi, _ := lf.Stat(); fi != nil && fi.Size() > 1<<20 {
			_ = lf.Truncate(0)
		}
		log.SetOutput(lf)
	}
	log.SetFlags(log.Ldate | log.Ltime)
	cleanupOldBinary()
	// одна копия приложения; после обновления старая копия ещё несколько секунд закрывается
	var ln net.Listener
	for i := 0; i < 30; i++ {
		if ln, err = net.Listen("tcp", "127.0.0.1:47391"); err == nil {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if ln == nil {
		log.Println("уже запущено — выходим")
		return
	}
	defer ln.Close()
	loadSettings()
	log.Println("старт", version, platformName())
	tray.Run(onReady, func() { log.Println("выход") })
}
