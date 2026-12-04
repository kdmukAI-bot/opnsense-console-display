# Drawing on FreeBSD's vt(4) console

How the display draws on OPNsense's console, and the console's rules it depends on. All
of these are from FreeBSD's source (`sys/teken/`, `sys/kern/subr_terminal.c`,
`sys/dev/vt/`, `usr.sbin/vidcontrol/`, `usr.bin/vtfontcvt/`, `sbin/devd/`, and
`libexec/rc/`), as OPNsense 26.7 builds it.

## Colors

- vt(4) has 16 colors, in ANSI order (0 black, 1 red, 2 green, 3 yellow, 4 blue, and so
  on, then the bright versions 8 to 15). The loader tunables `kern.vt.color.N.rgb`
  replace them at boot, and vt(4) stores each channel in whole percent, so a color comes
  out slightly rounded.
- The escape `ESC [ 38 ; 5 ; N m` (and `48` for the background) picks color N directly
  for N from 0 to 15, so the display can use every slot as foreground and background.
- Bold (`ESC [ 1 m`) turns a dark color into its bright one, so the display never uses
  it.

## Fonts

- A font loads per screen: `vidcontrol -f FILE < /dev/ttyvN` changes only screen N. The
  display's 12x24 font leaves OPNsense's console menu in its usual 8x16.
- vidcontrol reports a font the console refused with a warning on stderr but still exits
  0. The display checks the screen's size afterwards instead: 85 x 25 characters means
  the font took.
- The console refuses fonts altogether in text mode (`VT(vga): text 80x25` at boot).
  Fonts and the palette need a framebuffer console (`VT(efifb)` or `VT(vbefb)`).
- The font file format (`VFNT0002`, big-endian): a 32-byte header (width, height, glyph
  count, and four map counts), the glyph bitmaps, then the maps. Each map entry is a
  first character, a first glyph, and a run length minus one, sorted by character; the
  console rejects unsorted maps. Glyph 0 is what the console shows for a character the
  font lacks. tools/make_font.py writes it this way.

## The screen

- Writing the last cell of the bottom row can scroll the screen when autowrap is on. The
  display turns it off (`ESC [ ? 7 l`) and hides the cursor (`ESC [ ? 25 l`).
- vt(4) never blanks the screen on its own: the request to set a blanking time is
  accepted and ignored. A screen left on the dashboard stays lit.
- Alt+F1 to Alt+F12 switch screens in the console itself, so a program on a screen never
  sees them. `vidcontrol -s N` switches from a script, and `vidcontrol -i active` says
  which screen is showing.

## The mouse pointer

- vt(4) keeps one mouse pointer for all its screens. `vidcontrol -m on` shows it, in the
  middle of the screen, and `vidcontrol -m off` hides it. Either works from any screen
  and needs no mouse daemon; hiding a pointer that is already hidden does nothing.
- FreeBSD shows it without a mouse. devd starts the mouse daemon for every new
  `input/event` device (`/etc/devd/moused.conf`), and those come from keyboards and
  other inputs as well as mice. `moused_nondefault_enable` defaults to YES, so the start
  goes ahead, and the daemon's start script then runs `vidcontrol -m on` on every
  `/dev/ttyv*`, whether or not the daemon stays up. So a box with a USB keyboard and no
  mouse shows a pointer in the middle of every screen after boot.
- devd handles devices on its own schedule, possibly after the display has started, and
  again for any device plugged in later. The display therefore hides the pointer when it
  starts and again every minute, rather than once.
