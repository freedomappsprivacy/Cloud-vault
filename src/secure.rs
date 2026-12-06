//! Hardening of the process itself.

/// No core dumps (they could contain passwords or decrypted data) and no
/// ptrace by other processes of the same user.
pub fn harden_process() {
    unsafe {
        let r = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        libc::setrlimit(libc::RLIMIT_CORE, &r);
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
    // Exit quietly on "vault list | head" instead of an error.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    // New files are private to the owner by default.
    unsafe {
        libc::umask(0o077);
    }
}

/// Asks for a password in the terminal without echoing it.
pub fn prompt_password(label: &str) -> std::io::Result<zeroize::Zeroizing<String>> {
    use std::io::{BufRead, Write};
    eprint!("{label}: ");
    std::io::stderr().flush()?;
    let fd = libc::STDIN_FILENO;
    let mut old: libc::termios = unsafe { std::mem::zeroed() };
    let tty = unsafe { libc::tcgetattr(fd, &mut old) } == 0;
    if tty {
        let mut new = old;
        new.c_lflag &= !libc::ECHO;
        unsafe { libc::tcsetattr(fd, libc::TCSANOW, &new) };
    }
    let mut s = zeroize::Zeroizing::new(String::new());
    let r = std::io::stdin().lock().read_line(&mut s);
    if tty {
        unsafe { libc::tcsetattr(fd, libc::TCSANOW, &old) };
        eprintln!();
    }
    r?;
    while s.ends_with('\n') || s.ends_with('\r') {
        s.pop();
    }
    Ok(s)
}

// ------------------------------------------------------------------
// Wipe memory when it is freed.
//
// Found in the third audit (memory forensics): after locking, patient names
// were still in freed memory dozens of times (SQLite page cache, GUI text
// caches, lists), readable from a RAM dump, swap or a hibernation file.
// Instead of hunting every copy, every block of memory is zeroed when the
// program gives it back: Rust's allocator below, and SQLite's own allocator
// (`install_sqlite_zeroing`).

use std::alloc::{GlobalAlloc, Layout, System};

#[inline(always)]
unsafe fn wipe(p: *mut u8, n: usize) {
    unsafe { std::ptr::write_bytes(p, 0, n) };
    // Keep the compiler from removing the zeroing as a "dead store before free".
    std::hint::black_box(p);
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

const PAGE: usize = 4096;
/// Blocks from this size up are mapped directly from the kernel.
const DIRECT: usize = 128 * 1024;

fn direct(l: &Layout) -> bool {
    l.size() >= DIRECT && l.align() <= PAGE
}

fn round_pages(n: usize) -> usize {
    (n + PAGE - 1) & !(PAGE - 1)
}

/// Zeroes only the pages of a mapping that are actually in memory (asks the
/// kernel with mincore). Pages never touched cost nothing.
unsafe fn wipe_resident(p: *mut u8, len: usize) {
    let mut vec = [0u8; 1024]; // residency of up to 1024 pages (4 MiB) per call
    let mut off = 0;
    while off < len {
        let chunk = (len - off).min(vec.len() * PAGE);
        let pages = chunk / PAGE;
        let ok = unsafe { libc::mincore(p.add(off) as *mut libc::c_void, chunk, vec.as_mut_ptr()) } == 0;
        for i in 0..pages {
            if !ok || vec[i] & 1 == 1 {
                unsafe { std::ptr::write_bytes(p.add(off + i * PAGE), 0, PAGE) };
            }
        }
        off += chunk;
    }
    std::hint::black_box(p);
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Global allocator that leaves no data behind in freed memory:
/// * small blocks are zeroed before they go back to the normal allocator;
/// * large blocks (128 KiB and up) are mapped straight from the kernel; when
///   freed, the pages that are in memory are zeroed and the mapping is
///   returned to the kernel;
/// * growing a block never leaves the old copy behind (new + copy + wipe).
pub struct ZeroOnFree;

unsafe impl GlobalAlloc for ZeroOnFree {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if direct(&l) {
            let m = unsafe {
                libc::mmap(std::ptr::null_mut(), round_pages(l.size()), libc::PROT_READ | libc::PROT_WRITE,
                           libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0)
            };
            return if m == libc::MAP_FAILED { std::ptr::null_mut() } else { m as *mut u8 };
        }
        unsafe { System.alloc(l) }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        if direct(&l) {
            return unsafe { self.alloc(l) }; // fresh mappings are already zero
        }
        unsafe { System.alloc_zeroed(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe {
            if direct(&l) {
                let len = round_pages(l.size());
                wipe_resident(p, len);
                libc::munmap(p as *mut libc::c_void, len);
            } else {
                wipe(p, l.size());
                System.dealloc(p, l)
            }
        }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new_size: usize) -> *mut u8 {
        unsafe {
            let nl = Layout::from_size_align_unchecked(new_size, l.align());
            let np = self.alloc(nl);
            if !np.is_null() {
                std::ptr::copy_nonoverlapping(p, np, l.size().min(new_size));
                self.dealloc(p, l);
            }
            np
        }
    }
}

mod sqlite_mem {
    use std::os::raw::{c_int, c_void};
    const HDR: usize = 16; // keeps 16-byte alignment; stores the size

    unsafe extern "C" fn x_malloc(n: c_int) -> *mut c_void {
        if n <= 0 {
            return std::ptr::null_mut();
        }
        unsafe {
            let b = libc::malloc(n as usize + HDR) as *mut u8;
            if b.is_null() {
                return std::ptr::null_mut();
            }
            (b as *mut usize).write(n as usize);
            b.add(HDR) as *mut c_void
        }
    }
    unsafe extern "C" fn x_size(p: *mut c_void) -> c_int {
        if p.is_null() { 0 } else { unsafe { ((p as *mut u8).sub(HDR) as *mut usize).read() as c_int } }
    }
    unsafe extern "C" fn x_free(p: *mut c_void) {
        if p.is_null() {
            return;
        }
        unsafe {
            let b = (p as *mut u8).sub(HDR);
            let n = (b as *mut usize).read();
            super::wipe(b, n + HDR);
            libc::free(b as *mut c_void);
        }
    }
    unsafe extern "C" fn x_realloc(p: *mut c_void, n: c_int) -> *mut c_void {
        unsafe {
            if p.is_null() {
                return x_malloc(n);
            }
            if n <= 0 {
                x_free(p);
                return std::ptr::null_mut();
            }
            let np = x_malloc(n);
            if !np.is_null() {
                std::ptr::copy_nonoverlapping(p as *const u8, np as *mut u8, (x_size(p) as usize).min(n as usize));
                x_free(p);
            }
            np
        }
    }
    unsafe extern "C" fn x_roundup(n: c_int) -> c_int {
        (n + 7) & !7
    }
    unsafe extern "C" fn x_init(_: *mut c_void) -> c_int {
        0
    }
    unsafe extern "C" fn x_shutdown(_: *mut c_void) {}

    pub struct Methods(pub rusqlite::ffi::sqlite3_mem_methods);
    // Only function pointers and a null pointer; never changed.
    unsafe impl Sync for Methods {}

    pub static METHODS: Methods = Methods(rusqlite::ffi::sqlite3_mem_methods {
        xMalloc: Some(x_malloc),
        xFree: Some(x_free),
        xRealloc: Some(x_realloc),
        xSize: Some(x_size),
        xRoundup: Some(x_roundup),
        xInit: Some(x_init),
        xShutdown: Some(x_shutdown),
        pAppData: std::ptr::null_mut(),
    });
}

/// Makes SQLite zero its memory when freeing it. Must run before SQLite is
/// used for the first time. Returns false if SQLite refused.
pub fn install_sqlite_zeroing() -> bool {
    unsafe { rusqlite::ffi::sqlite3_config(rusqlite::ffi::SQLITE_CONFIG_MALLOC, &sqlite_mem::METHODS.0 as *const _) == 0 }
}

