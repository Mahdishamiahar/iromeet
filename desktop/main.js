/**
 * IroMeet Desktop (Irovan Meet) — Electron main process
 * Connects to the existing Cloudflare Worker deployment.
 * Bilingual UI: Persian (fa) and English (en), auto-detected from system locale.
 */
const { app, BrowserWindow, Menu, shell, session, ipcMain, dialog, Notification, nativeImage } = require('electron');
const path = require('path');
const fs = require('fs');

const WORKER_URL = 'https://irovan-meet.vipzexnet.workers.dev/';
const ORIGIN = 'https://irovan-meet.vipzexnet.workers.dev';
const SETTINGS_FILE = () => path.join(app.getPath('userData'), 'desktop-settings.json');

let mainWindow = null;
let splashWindow = null;
let currentLang = null;

// ---------------------------------------------------------------------------
// i18n strings
// ---------------------------------------------------------------------------
const I18N = {
  fa: {
    appTitle: 'آیرومیت — جلسه تصویری',
    appMenu: 'برنامه',
    about: 'درباره آیرومیت',
    checkUpdates: 'باز کردن صفحه نسخه‌ها',
    quit: 'خروج',
    viewMenu: 'نما',
    reload: 'بارگذاری مجدد',
    forceReload: 'بارگذاری اجباری',
    toggleDevTools: 'ابزار توسعه‌دهنده',
    zoomIn: 'بزرگ‌نمایی',
    zoomOut: 'کوچک‌نمایی',
    resetZoom: 'اندازه اصلی',
    fullscreen: 'تمام‌صفحه',
    langMenu: 'زبان رابط',
    fa: 'فارسی',
    en: 'English (انگلیسی)',
    helpMenu: 'راهنما',
    openSite: 'وب‌سایت آیرون',
    shortcuts: 'کلیدهای میان‌بر',
    shortcutBody:
      'Ctrl+R بارگذاری مجدد صفحه\nF11 یا Ctrl+Shift+F تمام‌صفحه\nCtrl+Plus / Ctrl+Minus بزرگ و کوچک‌نمایی\nCtrl+0 اندازه اصلی\nAlt+Left / Alt+Right رفتن به عقب و جلو',
    langChanged: 'زبان رابط تغییر کرد.',
    loading: 'در حال اتصال به سرور آیرون…',
    loadFailedTitle: 'اتصال برقرار نشد',
    loadFailedBody: 'اتصال به سرور آیرومیت ممکن نشد. اتصال اینترنت (و در صورت نیاز فیلترشکن) را بررسی کنید و دوباره تلاش کنید.',
    retry: 'تلاش دوباره',
    offline: 'ارتباط با سرور قطع شد — در حال تلاش دوباره…',
    notifyTitle: 'آیرومیت'
  },
  en: {
    appTitle: 'IroMeet — Video Meetings',
    appMenu: 'App',
    about: 'About IroMeet',
    checkUpdates: 'Open releases page',
    quit: 'Quit',
    viewMenu: 'View',
    reload: 'Reload',
    forceReload: 'Force Reload',
    toggleDevTools: 'Toggle Developer Tools',
    zoomIn: 'Zoom In',
    zoomOut: 'Zoom Out',
    resetZoom: 'Actual Size',
    fullscreen: 'Fullscreen',
    langMenu: 'Language',
    fa: 'فارسی (Persian)',
    en: 'English',
    helpMenu: 'Help',
    openSite: 'Irovan website',
    shortcuts: 'Keyboard shortcuts',
    shortcutBody:
      'Ctrl+R reload page\nF11 or Ctrl+Shift+F toggle fullscreen\nCtrl+Plus / Ctrl+Minus zoom in/out\nCtrl+0 reset zoom\nAlt+Left / Alt+Right back / forward',
    langChanged: 'Interface language changed.',
    loading: 'Connecting to the Irovan server…',
    loadFailedTitle: 'Connection failed',
    loadFailedBody: 'Could not reach the IroMeet server. Check your internet connection (and VPN if needed), then try again.',
    retry: 'Retry',
    offline: 'Server connection lost — retrying…',
    notifyTitle: 'IroMeet'
  }
};

function t(key) {
  const pack = I18N[currentLang] || I18N.en;
  return pack[key] || I18N.en[key] || key;
}

// ---------------------------------------------------------------------------
// Settings (language preference)
// ---------------------------------------------------------------------------
function loadLang() {
  try {
    const raw = fs.readFileSync(SETTINGS_FILE(), 'utf8');
    const saved = JSON.parse(raw).lang;
    if (saved === 'fa' || saved === 'en') return saved;
  } catch (_) { /* first run */ }
  // Auto-detect from system locale
  const loc = app.getLocale() || '';
  return loc.toLowerCase().startsWith('fa') ? 'fa' : 'en';
}

function saveLang(lang) {
  try {
    fs.writeFileSync(SETTINGS_FILE(), JSON.stringify({ lang }), 'utf8');
  } catch (e) {
    console.error('Cannot save settings:', e);
  }
}

// ---------------------------------------------------------------------------
// Single instance
// ---------------------------------------------------------------------------
const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.show();
      mainWindow.focus();
    }
  });
}

// ---------------------------------------------------------------------------
// Permissions (camera / microphone / notifications — required for meetings)
// ---------------------------------------------------------------------------
function setupPermissions() {
  const allowed = new Set([
    'media',
    'audioCapture',
    'videoCapture',
    'notifications',
    'fullscreen',
    'pointerLock',
    'clipboard-sanitized-write',
    'display-capture'
  ]);
  session.defaultSession.setPermissionRequestHandler((wc, permission, callback) => {
    callback(allowed.has(permission));
  });
  session.defaultSession.setPermissionCheckHandler((wc, permission) => allowed.has(permission));
}

// ---------------------------------------------------------------------------
// Splash window
// ---------------------------------------------------------------------------
function showSplash() {
  splashWindow = new BrowserWindow({
    width: 420,
    height: 320,
    frame: false,
    resizable: false,
    alwaysOnTop: true,
    center: true,
    show: true,
    backgroundColor: '#0f1117',
    webPreferences: { nodeIntegration: false, contextIsolation: true }
  });
  splashWindow.loadFile(path.join(__dirname, 'splash.html'), { hash: encodeURIComponent(currentLang) });
}

function closeSplash() {
  if (splashWindow && !splashWindow.isDestroyed()) {
    splashWindow.close();
    splashWindow = null;
  }
}

// ---------------------------------------------------------------------------
// Main window
// ---------------------------------------------------------------------------
function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1280,
    height: 820,
    minWidth: 900,
    minHeight: 600,
    show: false,
    backgroundColor: '#0f1117',
    title: t('appTitle'),
    icon: path.join(__dirname, 'build', 'icon.png'),
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      spellcheck: false,
      sandbox: false
    }
  });

  mainWindow.loadURL(WORKER_URL);

  mainWindow.webContents.on('did-start-loading', () => {
    if (mainWindow && !mainWindow.isDestroyed()) mainWindow.setTitle(t('loading'));
  });

  mainWindow.webContents.on('did-finish-load', () => {
    if (mainWindow && !mainWindow.isDestroyed()) {
      mainWindow.setTitle(t('appTitle'));
      closeSplash();
      mainWindow.show();
      mainWindow.focus();
    }
  });

  mainWindow.webContents.on('did-fail-load', (e, code, desc, url, isMainFrame) => {
    if (isMainFrame) {
      closeSplash();
      if (mainWindow && !mainWindow.isDestroyed()) {
        mainWindow.show();
        dialog.showMessageBox(mainWindow, {
          type: 'warning',
          title: t('loadFailedTitle'),
          message: t('loadFailedTitle'),
          detail: t('loadFailedBody'),
          buttons: [t('retry'), 'OK']
        }).then(({ response }) => {
          if (response === 0) mainWindow.loadURL(WORKER_URL);
        });
      }
    }
  });

  // Open external links in the system browser; keep the app on the Worker origin
  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    if (url.startsWith(ORIGIN)) {
      if (mainWindow && !mainWindow.isDestroyed()) mainWindow.loadURL(url);
      return { action: 'deny' };
    }
    shell.openExternal(url);
    return { action: 'deny' };
  });

  mainWindow.webContents.on('render-process-gone', () => {
    if (mainWindow && !mainWindow.isDestroyed()) mainWindow.reload();
  });
}

// ---------------------------------------------------------------------------
// Menu (bilingual, rebuilt on language switch)
// ---------------------------------------------------------------------------
function rebuildMenu() {
  const isMac = process.platform === 'darwin';
  const template = [
    ...(isMac ? [{
      label: 'IroMeet',
      submenu: [
        { role: 'about' },
        { type: 'separator' },
        { role: 'hide' },
        { role: 'quit', label: t('quit') }
      ]
    }] : []),
    {
      label: t('appMenu'),
      submenu: [
        {
          label: t('about'),
          click: () => dialog.showMessageBox(mainWindow, {
            type: 'info',
            title: t('about'),
            message: 'IroMeet — آیرومیت',
            detail: 'Irovan Meet Desktop v' + app.getVersion() +
              '\nنسخه دسکتاپ جلسه تصویری آیرون\nVideo meetings desktop client\n\nhttps://irovanai.cv',
            buttons: ['OK'],
            icon: nativeImage.createFromPath(path.join(__dirname, 'build', 'icon.png'))
          })
        },
        {
          label: t('checkUpdates'),
          click: () => shell.openExternal('https://github.com/Mahdishamiahar/iromeet/releases')
        },
        { type: 'separator' },
        {
          label: t('langMenu'),
          submenu: [
            {
              label: t('fa'),
              type: 'radio',
              checked: currentLang === 'fa',
              click: () => switchLang('fa')
            },
            {
              label: t('en'),
              type: 'radio',
              checked: currentLang === 'en',
              click: () => switchLang('en')
            }
          ]
        },
        { type: 'separator' },
        { role: 'quit', label: t('quit') }
      ]
    },
    {
      label: t('viewMenu'),
      submenu: [
        { role: 'reload', label: t('reload') },
        { role: 'forceReload', label: t('forceReload') },
        { role: 'toggleDevTools', label: t('toggleDevTools') },
        { type: 'separator' },
        { role: 'resetZoom', label: t('resetZoom') },
        { role: 'zoomIn', label: t('zoomIn') },
        { role: 'zoomOut', label: t('zoomOut') },
        { type: 'separator' },
        { role: 'togglefullscreen', label: t('fullscreen') }
      ]
    },
    {
      label: t('helpMenu'),
      submenu: [
        {
          label: t('openSite'),
          click: () => shell.openExternal('https://irovanai.cv')
        },
        {
          label: t('shortcuts'),
          click: () => dialog.showMessageBox(mainWindow, {
            type: 'info',
            title: t('shortcuts'),
            message: t('shortcuts'),
            detail: t('shortcutBody'),
            buttons: ['OK']
          })
        }
      ]
    }
  ];
  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
  if (mainWindow && !mainWindow.isDestroyed()) mainWindow.autoHideMenuBar = true;
}

function switchLang(lang) {
  if (lang === currentLang) return;
  currentLang = lang;
  saveLang(lang);
  rebuildMenu();
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents.send('iromeet:lang', lang);
    mainWindow.setTitle(t('appTitle'));
  }
}

// ---------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------
app.whenReady().then(() => {
  currentLang = loadLang();

  setupPermissions();

  // Media flags for reliable WebRTC
  app.commandLine.appendSwitch('autoplay-policy', 'no-user-gesture-required');

  // Handle notification clicks
  ipcMain.on('iromeet:notify-click', () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.show();
      mainWindow.focus();
    }
  });

  showSplash();
  rebuildMenu();
  createWindow();

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});
