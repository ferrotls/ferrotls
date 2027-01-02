! FerroTLS Fortran binding (iso_c_binding over include/ferrotls.h). Sans-IO.
! STATUS: written, UNTESTED (no Fortran compiler where it was written). See docs/bindings.md.
! Strings passed to C must be NUL-terminated where the header says const char* (use c_str()).
! Certificate verification cannot be disabled through this API. One object, one thread at a time.
module ferrotls
  use, intrinsic :: iso_c_binding
  implicit none
  private
  public :: ft_abi_version, ft_version, ft_last_error
  public :: ft_roots_new, ft_roots_add_pem, ft_roots_free
  public :: ft_client_config_new, ft_client_config_alpn, ft_client_config_free
  public :: ft_server_config_new, ft_server_config_alpn, ft_server_config_free
  public :: ft_client_session_new, ft_server_session_new, ft_session_free
  public :: ft_feed, ft_advance, ft_take_output, ft_write, ft_read, ft_close_notify, ft_handshaking, ft_protocol
  public :: FT_OK, FT_WANT_INPUT, FT_CLEAN_EOF, FT_BUFFER_TOO_SMALL, FT_NONE, FT_REPLY
  ! DTLS (written blind, never compiled or run). now_ms is a monotonic millisecond counter you choose (the library has no clock).
  public :: ft_dtls_client_new, ft_dtls_free, ft_dtls_handle_datagram, ft_dtls_handle_timeout, ft_dtls_poll_transmit
  public :: ft_dtls_poll_timeout, ft_dtls_write, ft_dtls_read, ft_dtls_close, ft_dtls_handshaking, ft_dtls_protocol
  public :: ft_dtls_listener_new, ft_dtls_listener_free, ft_dtls_listener_accept

  integer, parameter :: FT_OK = 0, FT_WANT_INPUT = 1, FT_CLEAN_EOF = 2, FT_BUFFER_TOO_SMALL = -9, FT_NONE = 3, FT_REPLY = 4

  interface
    function c_abi() bind(C, name="ferrotls_abi_version") result(v)
      import :: c_int32_t
      integer(c_int32_t) :: v
    end function
    function c_version() bind(C, name="ferrotls_version") result(p)
      import :: c_ptr
      type(c_ptr) :: p
    end function
    function c_last(buf, cap, needed) bind(C, name="ferrotls_last_error_message") result(st)
      import :: c_int, c_char, c_size_t
      character(kind=c_char), dimension(*) :: buf
      integer(c_size_t), value :: cap
      integer(c_size_t) :: needed
      integer(c_int) :: st
    end function
    function c_roots_new(out) bind(C, name="ferrotls_roots_new") result(st)
      import :: c_int, c_ptr
      type(c_ptr) :: out
      integer(c_int) :: st
    end function
    function c_roots_add(r, pem, n, added, skipped) bind(C, name="ferrotls_roots_add_pem") result(st)
      import :: c_int, c_ptr, c_char, c_size_t
      type(c_ptr), value :: r
      character(kind=c_char), dimension(*), intent(in) :: pem
      integer(c_size_t), value :: n
      integer(c_size_t) :: added, skipped
      integer(c_int) :: st
    end function
    subroutine c_roots_free(r) bind(C, name="ferrotls_roots_free")
      import :: c_ptr
      type(c_ptr), value :: r
    end subroutine
    function c_cc_new(roots, out) bind(C, name="ferrotls_client_config_new") result(st)
      import :: c_int, c_ptr
      type(c_ptr), value :: roots
      type(c_ptr) :: out
      integer(c_int) :: st
    end function
    function c_cc_alpn(c, protos, lens, n) bind(C, name="ferrotls_client_config_set_alpn") result(st)
      import :: c_int, c_ptr, c_size_t
      type(c_ptr), value :: c
      type(c_ptr), dimension(*), intent(in) :: protos
      integer(c_size_t), dimension(*), intent(in) :: lens
      integer(c_size_t), value :: n
      integer(c_int) :: st
    end function
    subroutine c_cc_free(c) bind(C, name="ferrotls_client_config_free")
      import :: c_ptr
      type(c_ptr), value :: c
    end subroutine
    function c_sc_new(cert, cl, key, kl, out) bind(C, name="ferrotls_server_config_new") result(st)
      import :: c_int, c_ptr, c_char, c_size_t
      character(kind=c_char), dimension(*), intent(in) :: cert, key
      integer(c_size_t), value :: cl, kl
      type(c_ptr) :: out
      integer(c_int) :: st
    end function
    function c_sc_alpn(c, protos, lens, n) bind(C, name="ferrotls_server_config_set_alpn") result(st)
      import :: c_int, c_ptr, c_size_t
      type(c_ptr), value :: c
      type(c_ptr), dimension(*), intent(in) :: protos
      integer(c_size_t), dimension(*), intent(in) :: lens
      integer(c_size_t), value :: n
      integer(c_int) :: st
    end function
    subroutine c_sc_free(c) bind(C, name="ferrotls_server_config_free")
      import :: c_ptr
      type(c_ptr), value :: c
    end subroutine
    function c_cs_new(cfg, name, out) bind(C, name="ferrotls_client_session_new") result(st)
      import :: c_int, c_ptr, c_char
      type(c_ptr), value :: cfg
      character(kind=c_char), dimension(*), intent(in) :: name
      type(c_ptr) :: out
      integer(c_int) :: st
    end function
    function c_ss_new(cfg, out) bind(C, name="ferrotls_server_session_new") result(st)
      import :: c_int, c_ptr
      type(c_ptr), value :: cfg
      type(c_ptr) :: out
      integer(c_int) :: st
    end function
    subroutine c_s_free(s) bind(C, name="ferrotls_session_free")
      import :: c_ptr
      type(c_ptr), value :: s
    end subroutine
    function c_s_feed(s, d, n) bind(C, name="ferrotls_session_feed") result(st)
      import :: c_int, c_ptr, c_char, c_size_t
      type(c_ptr), value :: s
      character(kind=c_char), dimension(*), intent(in) :: d
      integer(c_size_t), value :: n
      integer(c_int) :: st
    end function
    function c_s_adv(s) bind(C, name="ferrotls_session_advance") result(st)
      import :: c_int, c_ptr
      type(c_ptr), value :: s
      integer(c_int) :: st
    end function
    function c_s_outlen(s) bind(C, name="ferrotls_session_output_len") result(n)
      import :: c_ptr, c_size_t
      type(c_ptr), value :: s
      integer(c_size_t) :: n
    end function
    function c_s_take(s, buf, cap, written) bind(C, name="ferrotls_session_take_output") result(st)
      import :: c_int, c_ptr, c_char, c_size_t
      type(c_ptr), value :: s
      character(kind=c_char), dimension(*) :: buf
      integer(c_size_t), value :: cap
      integer(c_size_t) :: written
      integer(c_int) :: st
    end function
    function c_s_read(s, buf, cap, n) bind(C, name="ferrotls_session_read") result(st)
      import :: c_int, c_ptr, c_char, c_size_t
      type(c_ptr), value :: s
      character(kind=c_char), dimension(*) :: buf
      integer(c_size_t), value :: cap
      integer(c_size_t) :: n
      integer(c_int) :: st
    end function
    function c_s_write(s, d, n) bind(C, name="ferrotls_session_write") result(st)
      import :: c_int, c_ptr, c_char, c_size_t
      type(c_ptr), value :: s
      character(kind=c_char), dimension(*), intent(in) :: d
      integer(c_size_t), value :: n
      integer(c_int) :: st
    end function
    function c_s_close(s) bind(C, name="ferrotls_session_close") result(st)
      import :: c_int, c_ptr
      type(c_ptr), value :: s
      integer(c_int) :: st
    end function
    function c_s_hs(s) bind(C, name="ferrotls_session_is_handshaking") result(st)
      import :: c_int, c_ptr
      type(c_ptr), value :: s
      integer(c_int) :: st
    end function
    function c_s_proto(s) bind(C, name="ferrotls_session_protocol") result(p)
      import :: c_ptr
      type(c_ptr), value :: s
      type(c_ptr) :: p
    end function
    function c_d_client(cfg, name, version, options, now, out) bind(C, name="ferrotls_dtls_client_new") result(st)
      import :: c_int, c_ptr, c_char, c_int64_t
      type(c_ptr), value :: cfg, options
      character(kind=c_char), dimension(*), intent(in) :: name
      integer(c_int), value :: version
      integer(c_int64_t), value :: now
      type(c_ptr) :: out
      integer(c_int) :: st
    end function
    subroutine c_d_free(s) bind(C, name="ferrotls_dtls_free")
      import :: c_ptr
      type(c_ptr), value :: s
    end subroutine
    function c_d_handle(s, d, n, now) bind(C, name="ferrotls_dtls_handle_datagram") result(st)
      import :: c_int, c_ptr, c_char, c_size_t, c_int64_t
      type(c_ptr), value :: s
      character(kind=c_char), dimension(*), intent(in) :: d
      integer(c_size_t), value :: n
      integer(c_int64_t), value :: now
      integer(c_int) :: st
    end function
    function c_d_timeout(s, now) bind(C, name="ferrotls_dtls_handle_timeout") result(st)
      import :: c_int, c_ptr, c_int64_t
      type(c_ptr), value :: s
      integer(c_int64_t), value :: now
      integer(c_int) :: st
    end function
    function c_d_poll(s, buf, cap, written) bind(C, name="ferrotls_dtls_poll_transmit") result(st)
      import :: c_int, c_ptr, c_char, c_size_t
      type(c_ptr), value :: s
      character(kind=c_char), dimension(*) :: buf
      integer(c_size_t), value :: cap
      integer(c_size_t) :: written
      integer(c_int) :: st
    end function
    function c_d_pollto(s, now, deadline) bind(C, name="ferrotls_dtls_poll_timeout") result(st)
      import :: c_int, c_ptr, c_int64_t
      type(c_ptr), value :: s
      integer(c_int64_t), value :: now
      integer(c_int64_t) :: deadline
      integer(c_int) :: st
    end function
    function c_d_write(s, d, n) bind(C, name="ferrotls_dtls_write") result(st)
      import :: c_int, c_ptr, c_char, c_size_t
      type(c_ptr), value :: s
      character(kind=c_char), dimension(*), intent(in) :: d
      integer(c_size_t), value :: n
      integer(c_int) :: st
    end function
    function c_d_read(s, buf, cap, n) bind(C, name="ferrotls_dtls_read") result(st)
      import :: c_int, c_ptr, c_char, c_size_t
      type(c_ptr), value :: s
      character(kind=c_char), dimension(*) :: buf
      integer(c_size_t), value :: cap
      integer(c_size_t) :: n
      integer(c_int) :: st
    end function
    function c_d_close(s) bind(C, name="ferrotls_dtls_close") result(st)
      import :: c_int, c_ptr
      type(c_ptr), value :: s
      integer(c_int) :: st
    end function
    function c_d_hs(s) bind(C, name="ferrotls_dtls_is_handshaking") result(st)
      import :: c_int, c_ptr
      type(c_ptr), value :: s
      integer(c_int) :: st
    end function
    function c_d_proto(s) bind(C, name="ferrotls_dtls_protocol") result(p)
      import :: c_ptr
      type(c_ptr), value :: s
      type(c_ptr) :: p
    end function
    function c_dl_new(cfg, options, now, out) bind(C, name="ferrotls_dtls_listener_new") result(st)
      import :: c_int, c_ptr, c_int64_t
      type(c_ptr), value :: cfg, options
      integer(c_int64_t), value :: now
      type(c_ptr) :: out
      integer(c_int) :: st
    end function
    subroutine c_dl_free(l) bind(C, name="ferrotls_dtls_listener_free")
      import :: c_ptr
      type(c_ptr), value :: l
    end subroutine
    function c_dl_accept(l, peer, pl, d, n, now, reply, rcap, rlen, out) bind(C, name="ferrotls_dtls_listener_accept") result(st)
      import :: c_int, c_ptr, c_char, c_size_t, c_int64_t
      type(c_ptr), value :: l
      character(kind=c_char), dimension(*), intent(in) :: peer, d
      integer(c_size_t), value :: pl, n, rcap
      integer(c_int64_t), value :: now
      character(kind=c_char), dimension(*) :: reply
      integer(c_size_t) :: rlen
      type(c_ptr) :: out
      integer(c_int) :: st
    end function
    function c_strlen(p) bind(C, name="strlen") result(n)
      import :: c_ptr, c_size_t
      type(c_ptr), value :: p
      integer(c_size_t) :: n
    end function
  end interface

contains

  function c_str(s) result(r)
    character(len=*), intent(in) :: s
    character(kind=c_char), allocatable :: r(:)
    integer :: i
    allocate (r(len(s) + 1))
    do i = 1, len(s)
      r(i) = s(i:i)
    end do
    r(len(s) + 1) = c_null_char
  end function

  integer function ft_abi_version()
    ft_abi_version = int(c_abi())
  end function

  function ft_version() result(s)
    character(len=:), allocatable :: s
    s = from_c(c_version())
  end function

  function from_c(p) result(s)
    type(c_ptr), intent(in) :: p
    character(len=:), allocatable :: s
    character(kind=c_char), pointer :: a(:)
    integer :: i, n
    if (.not. c_associated(p)) then
      s = ""
      return
    end if
    n = int(c_strlen(p))
    call c_f_pointer(p, a, [n])
    allocate (character(len=n) :: s)
    do i = 1, n
      s(i:i) = a(i)
    end do
  end function

  !> Text of the last error on this thread ("" if none).
  function ft_last_error() result(s)
    character(len=:), allocatable :: s
    character(kind=c_char), allocatable :: b(:)
    integer(c_size_t) :: need
    integer(c_int) :: st
    integer :: i
    st = c_last(b, 0_c_size_t, need)
    if (need == 0) then
      s = ""
      return
    end if
    allocate (b(need))
    st = c_last(b, need, need)
    allocate (character(len=need) :: s)
    do i = 1, int(need)
      s(i:i) = b(i)
    end do
  end function

  integer function ft_roots_new(h)
    type(c_ptr), intent(out) :: h
    ft_roots_new = int(c_roots_new(h))
  end function
  integer function ft_roots_add_pem(h, pem, added)
    type(c_ptr), intent(in) :: h
    character(len=*), intent(in) :: pem
    integer, intent(out) :: added
    integer(c_size_t) :: a, s
    character(kind=c_char), allocatable :: b(:)
    integer :: i
    allocate (b(len(pem)))
    do i = 1, len(pem)
      b(i) = pem(i:i)
    end do
    ft_roots_add_pem = int(c_roots_add(h, b, int(len(pem), c_size_t), a, s))
    added = int(a)
  end function
  subroutine ft_roots_free(h)
    type(c_ptr), intent(in) :: h
    call c_roots_free(h)
  end subroutine

  integer function ft_client_config_new(roots, h)
    type(c_ptr), intent(in) :: roots
    type(c_ptr), intent(out) :: h
    ft_client_config_new = int(c_cc_new(roots, h))
  end function
  !> Sets up to 4 ALPN protocols.
  integer function ft_client_config_alpn(h, p1, p2)
    type(c_ptr), intent(in) :: h
    character(len=*), intent(in) :: p1
    character(len=*), intent(in), optional :: p2
    ft_client_config_alpn = alpn2(h, p1, p2, .false.)
  end function
  subroutine ft_client_config_free(h)
    type(c_ptr), intent(in) :: h
    call c_cc_free(h)
  end subroutine

  integer function ft_server_config_new(cert, key, h)
    character(len=*), intent(in) :: cert, key
    type(c_ptr), intent(out) :: h
    character(kind=c_char), allocatable :: c(:), k(:)
    integer :: i
    allocate (c(len(cert)), k(len(key)))
    do i = 1, len(cert)
      c(i) = cert(i:i)
    end do
    do i = 1, len(key)
      k(i) = key(i:i)
    end do
    ft_server_config_new = int(c_sc_new(c, int(len(cert), c_size_t), k, int(len(key), c_size_t), h))
  end function
  integer function ft_server_config_alpn(h, p1, p2)
    type(c_ptr), intent(in) :: h
    character(len=*), intent(in) :: p1
    character(len=*), intent(in), optional :: p2
    ft_server_config_alpn = alpn2(h, p1, p2, .true.)
  end function
  subroutine ft_server_config_free(h)
    type(c_ptr), intent(in) :: h
    call c_sc_free(h)
  end subroutine

  integer function alpn2(h, p1, p2, server)
    type(c_ptr), intent(in) :: h
    character(len=*), intent(in) :: p1
    character(len=*), intent(in), optional :: p2
    logical, intent(in) :: server
    character(kind=c_char), target :: a(len(p1)), b(64)
    type(c_ptr) :: ptrs(2)
    integer(c_size_t) :: lens(2), n
    integer :: i
    do i = 1, len(p1)
      a(i) = p1(i:i)
    end do
    ptrs(1) = c_loc(a(1)); lens(1) = int(len(p1), c_size_t); n = 1
    if (present(p2)) then
      do i = 1, len(p2)
        b(i) = p2(i:i)
      end do
      ptrs(2) = c_loc(b(1)); lens(2) = int(len(p2), c_size_t); n = 2
    end if
    if (server) then
      alpn2 = int(c_sc_alpn(h, ptrs, lens, n))
    else
      alpn2 = int(c_cc_alpn(h, ptrs, lens, n))
    end if
  end function

  integer function ft_client_session_new(cfg, server_name, h)
    type(c_ptr), intent(in) :: cfg
    character(len=*), intent(in) :: server_name
    type(c_ptr), intent(out) :: h
    ft_client_session_new = int(c_cs_new(cfg, c_str(server_name), h))
  end function
  integer function ft_server_session_new(cfg, h)
    type(c_ptr), intent(in) :: cfg
    type(c_ptr), intent(out) :: h
    ft_server_session_new = int(c_ss_new(cfg, h))
  end function
  subroutine ft_session_free(h)
    type(c_ptr), intent(in) :: h
    call c_s_free(h)
  end subroutine

  integer function ft_feed(s, d)
    type(c_ptr), intent(in) :: s
    character(len=*), intent(in) :: d
    character(kind=c_char), allocatable :: b(:)
    integer :: i
    allocate (b(max(len(d), 1)))
    do i = 1, len(d)
      b(i) = d(i:i)
    end do
    ft_feed = int(c_s_feed(s, b, int(len(d), c_size_t)))
  end function
  integer function ft_advance(s)
    type(c_ptr), intent(in) :: s
    ft_advance = int(c_s_adv(s))
  end function
  !> Pending bytes to send (allocatable string; length 0 if none).
  function ft_take_output(s, status) result(out)
    type(c_ptr), intent(in) :: s
    integer, intent(out) :: status
    character(len=:), allocatable :: out
    character(kind=c_char), allocatable :: b(:)
    integer(c_size_t) :: n, w
    integer :: i
    n = c_s_outlen(s)
    status = 0
    if (n == 0) then
      out = ""
      return
    end if
    allocate (b(n))
    status = int(c_s_take(s, b, n, w))
    allocate (character(len=w) :: out)
    do i = 1, int(w)
      out(i:i) = b(i)
    end do
  end function
  integer function ft_write(s, d)
    type(c_ptr), intent(in) :: s
    character(len=*), intent(in) :: d
    character(kind=c_char), allocatable :: b(:)
    integer :: i
    allocate (b(max(len(d), 1)))
    do i = 1, len(d)
      b(i) = d(i:i)
    end do
    ft_write = int(c_s_write(s, b, int(len(d), c_size_t)))
  end function
  !> Decrypted data; `status` is FT_OK / FT_WANT_INPUT / FT_CLEAN_EOF or a negative error.
  function ft_read(s, status) result(out)
    type(c_ptr), intent(in) :: s
    integer, intent(out) :: status
    character(len=:), allocatable :: out
    character(kind=c_char) :: b(16384)
    integer(c_size_t) :: n
    integer :: i
    status = int(c_s_read(s, b, 16384_c_size_t, n))
    if (status < 0) then
      out = ""
      return
    end if
    allocate (character(len=n) :: out)
    do i = 1, int(n)
      out(i:i) = b(i)
    end do
  end function
  integer function ft_close_notify(s)
    type(c_ptr), intent(in) :: s
    ft_close_notify = int(c_s_close(s))
  end function
  logical function ft_handshaking(s)
    type(c_ptr), intent(in) :: s
    ft_handshaking = c_s_hs(s) /= 0
  end function
  function ft_protocol(s) result(r)
    type(c_ptr), intent(in) :: s
    character(len=:), allocatable :: r
    r = from_c(c_s_proto(s))
  end function

  ! ---------------------------------------------------------------------------------------------------------------------------------
  ! DTLS (RFC 6347 / 9147). Datagrams, not a byte stream. Options (SRTP, connection IDs, pinning, padding) are not exposed here.

  function to_bytes(s) result(b)
    character(len=*), intent(in) :: s
    character(kind=c_char), allocatable :: b(:)
    integer :: i
    allocate (b(max(len(s), 1)))
    do i = 1, len(s)
      b(i) = s(i:i)
    end do
  end function

  function from_bytes(b, n) result(s)
    character(kind=c_char), intent(in) :: b(*)
    integer, intent(in) :: n
    character(len=:), allocatable :: s
    integer :: i
    allocate (character(len=n) :: s)
    do i = 1, n
      s(i:i) = b(i)
    end do
  end function

  !> version: 13, 12, or 0 (offer both in one ClientHello).
  integer function ft_dtls_client_new(cfg, server_name, version, now_ms, h)
    type(c_ptr), intent(in) :: cfg
    character(len=*), intent(in) :: server_name
    integer, intent(in) :: version
    integer(c_int64_t), intent(in) :: now_ms
    type(c_ptr), intent(out) :: h
    ft_dtls_client_new = int(c_d_client(cfg, c_str(server_name), int(version, c_int), c_null_ptr, now_ms, h))
  end function
  subroutine ft_dtls_free(h)
    type(c_ptr), intent(in) :: h
    call c_d_free(h)
  end subroutine
  integer function ft_dtls_handle_datagram(s, d, now_ms)
    type(c_ptr), intent(in) :: s
    character(len=*), intent(in) :: d
    integer(c_int64_t), intent(in) :: now_ms
    ft_dtls_handle_datagram = int(c_d_handle(s, to_bytes(d), int(len(d), c_size_t), now_ms))
  end function
  !> Call when ft_dtls_poll_timeout's deadline has passed: retransmits, or returns -13 (timeout) after the last retry.
  integer function ft_dtls_handle_timeout(s, now_ms)
    type(c_ptr), intent(in) :: s
    integer(c_int64_t), intent(in) :: now_ms
    ft_dtls_handle_timeout = int(c_d_timeout(s, now_ms))
  end function
  !> The next datagram to send; status = FT_NONE (and a zero-length result) when none is pending, or a negative error.
  function ft_dtls_poll_transmit(s, status) result(out)
    type(c_ptr), intent(in) :: s
    integer, intent(out) :: status
    character(len=:), allocatable :: out
    character(kind=c_char), allocatable :: b(:)
    integer(c_size_t) :: w
    integer :: cap
    cap = 2048
    out = ""
    do
      if (allocated(b)) deallocate (b)
      allocate (b(cap))
      w = 0
      status = int(c_d_poll(s, b, int(cap, c_size_t), w))
      if (status == FT_BUFFER_TOO_SMALL) then
        cap = int(w)
        cycle
      end if
      exit
    end do
    if (status < 0 .or. status == FT_NONE) return
    out = from_bytes(b, int(w))
  end function
  !> deadline_ms in the same unit as now_ms; status FT_NONE when no timer runs.
  integer function ft_dtls_poll_timeout(s, now_ms, deadline_ms)
    type(c_ptr), intent(in) :: s
    integer(c_int64_t), intent(in) :: now_ms
    integer(c_int64_t), intent(out) :: deadline_ms
    deadline_ms = 0
    ft_dtls_poll_timeout = int(c_d_pollto(s, now_ms, deadline_ms))
  end function
  integer function ft_dtls_write(s, d)
    type(c_ptr), intent(in) :: s
    character(len=*), intent(in) :: d
    ft_dtls_write = int(c_d_write(s, to_bytes(d), int(len(d), c_size_t)))
  end function
  !> The next received datagram; status FT_OK / FT_WANT_INPUT / FT_CLEAN_EOF or a negative error.
  function ft_dtls_read(s, status) result(out)
    type(c_ptr), intent(in) :: s
    integer, intent(out) :: status
    character(len=:), allocatable :: out
    character(kind=c_char), allocatable :: b(:)
    integer(c_size_t) :: n
    integer :: cap
    cap = 2048
    out = ""
    do
      if (allocated(b)) deallocate (b)
      allocate (b(cap))
      n = 0
      status = int(c_d_read(s, b, int(cap, c_size_t), n))
      if (status == FT_BUFFER_TOO_SMALL) then
        cap = int(n)
        cycle
      end if
      exit
    end do
    if (status < 0) return
    out = from_bytes(b, int(n))
  end function
  integer function ft_dtls_close(s)
    type(c_ptr), intent(in) :: s
    ft_dtls_close = int(c_d_close(s))
  end function
  logical function ft_dtls_handshaking(s)
    type(c_ptr), intent(in) :: s
    ft_dtls_handshaking = c_d_hs(s) /= 0
  end function
  function ft_dtls_protocol(s) result(r)
    type(c_ptr), intent(in) :: s
    character(len=:), allocatable :: r
    r = from_c(c_d_proto(s))
  end function

  !> A DTLS server: answers each peer's first hello statelessly (cookie), creates a session only for a hello with a valid cookie.
  integer function ft_dtls_listener_new(cfg, now_ms, l)
    type(c_ptr), intent(in) :: cfg
    integer(c_int64_t), intent(in) :: now_ms
    type(c_ptr), intent(out) :: l
    ft_dtls_listener_new = int(c_dl_new(cfg, c_null_ptr, now_ms, l))
  end function
  subroutine ft_dtls_listener_free(l)
    type(c_ptr), intent(in) :: l
    call c_dl_free(l)
  end subroutine
  !> For a datagram from a peer without a session (peer = opaque sender id, e.g. the address text; the cookie is bound to it).
  !> Result 0 (FT_OK): `session` is a new session that consumed the datagram, route this peer to it.
  !> Result FT_REPLY: send `reply` back to the peer, no session yet. Result FT_NONE: not a usable hello, drop it. Negative: error.
  integer function ft_dtls_listener_accept(l, peer, datagram, now_ms, reply, session)
    type(c_ptr), intent(in) :: l
    character(len=*), intent(in) :: peer, datagram
    integer(c_int64_t), intent(in) :: now_ms
    character(len=:), allocatable, intent(out) :: reply
    type(c_ptr), intent(out) :: session
    character(kind=c_char), allocatable :: rb(:)
    integer(c_size_t) :: rl
    integer :: cap
    cap = 2048
    reply = ""
    session = c_null_ptr
    do
      if (allocated(rb)) deallocate (rb)
      allocate (rb(cap))
      rl = 0
      ft_dtls_listener_accept = int(c_dl_accept(l, to_bytes(peer), int(len(peer), c_size_t), to_bytes(datagram), &
                                                int(len(datagram), c_size_t), now_ms, rb, int(cap, c_size_t), rl, session))
      if (ft_dtls_listener_accept == FT_BUFFER_TOO_SMALL) then
        cap = int(rl)
        cycle
      end if
      exit
    end do
    if (ft_dtls_listener_accept == FT_REPLY) reply = from_bytes(rb, int(rl))
  end function
end module ferrotls
