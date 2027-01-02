! Run: scripts/test_fortran_binding.sh. Needs FERROTLS_TEST_PKI. STATUS: untested.
program test_ferrotls
  use, intrinsic :: iso_c_binding
  use ferrotls
  implicit none
  integer :: failures = 0

  call t_version()
  call t_session()
  call t_wrong_name()
  call t_dtls(13, "DTLS 1.3")
  call t_dtls(12, "DTLS 1.2")
  if (failures /= 0) stop 1
  print '(a)', "all passed"

contains

  subroutine check(ok, what)
    logical, intent(in) :: ok
    character(len=*), intent(in) :: what
    if (ok) then
      print '(2a)', "ok   ", what
    else
      print '(2a)', "FAIL ", what
      failures = failures + 1
    end if
  end subroutine

  function slurp(name) result(s)
    character(len=*), intent(in) :: name
    character(len=:), allocatable :: s
    character(len=1024) :: dir
    integer :: u, n, st
    call get_environment_variable("FERROTLS_TEST_PKI", dir, status=st)
    if (st /= 0) error stop "FERROTLS_TEST_PKI not set"
    open (newunit=u, file=trim(dir)//"/"//name, access="stream", form="unformatted", status="old", action="read")
    inquire (unit=u, size=n)
    allocate (character(len=n) :: s)
    read (u) s
    close (u)
  end function

  subroutine pump(a, b, st)
    type(c_ptr), intent(in) :: a, b
    integer, intent(out) :: st
    integer :: i, s2
    character(len=:), allocatable :: o
    logical :: moved
    st = 0
    do i = 1, 16
      moved = .false.
      o = ft_take_output(a, s2)
      if (len(o) > 0) then
        st = ft_feed(b, o); if (st < 0) return
        st = ft_advance(b); if (st < 0) return
        moved = .true.
      end if
      o = ft_take_output(b, s2)
      if (len(o) > 0) then
        st = ft_feed(a, o); if (st < 0) return
        st = ft_advance(a); if (st < 0) return
        moved = .true.
      end if
      if (.not. moved) exit
    end do
  end subroutine

  subroutine make(name, cc, sc, c, s)
    character(len=*), intent(in) :: name
    type(c_ptr), intent(out) :: cc, sc, c, s
    type(c_ptr) :: roots
    integer :: st, added
    st = ft_roots_new(roots)
    st = ft_roots_add_pem(roots, slurp("ca.pem"), added)
    st = ft_client_config_new(roots, cc)
    st = ft_client_config_alpn(cc, "h2", "http/1.1")
    st = ft_server_config_new(slurp("cert.pem"), slurp("key.pem"), sc)
    st = ft_server_config_alpn(sc, "http/1.1")
    st = ft_client_session_new(cc, name, c)
    st = ft_server_session_new(sc, s)
    st = ft_advance(c)
  end subroutine

  subroutine t_version()
    call check(ft_abi_version() == 1 .and. len(ft_version()) > 0, "version")
  end subroutine

  subroutine t_session()
    type(c_ptr) :: cc, sc, c, s
    integer :: st, rs
    character(len=:), allocatable :: d
    call make("ferro.test", cc, sc, c, s)
    call pump(c, s, st)
    call check(st >= 0 .and. .not. ft_handshaking(c) .and. .not. ft_handshaking(s), "handshake completes")
    call check(ft_protocol(c) == "TLS 1.3", "TLS 1.3")
    st = ft_write(c, "hello from fortran")
    call pump(c, s, st)
    d = ft_read(s, rs)
    call check(d == "hello from fortran" .and. rs == FT_OK, "data client->server")
    st = ft_close_notify(c)
    call pump(c, s, st)
    d = ft_read(s, rs)
    call check(rs == FT_CLEAN_EOF, "clean EOF after close_notify")
    call ft_session_free(c); call ft_session_free(s)
    call ft_client_config_free(cc); call ft_server_config_free(sc)
  end subroutine

  subroutine t_wrong_name()
    type(c_ptr) :: cc, sc, c, s
    integer :: st
    call make("other.example", cc, sc, c, s)
    call pump(c, s, st)
    call check(st < 0, "wrong server name is refused")
    call ft_session_free(c); call ft_session_free(s)
    call ft_client_config_free(cc); call ft_server_config_free(sc)
  end subroutine

  !> DTLS (written blind, never compiled): listener -> handshake -> data -> close_notify.
  subroutine t_dtls(version, want)
    integer, intent(in) :: version
    character(len=*), intent(in) :: want
    type(c_ptr) :: roots, cc, sc, l, c, s
    integer(c_int64_t) :: now
    integer :: st, i, rs, added, k
    logical :: have
    character(len=:), allocatable :: d, reply
    character(len=*), parameter :: peer = "10.0.0.1:5000"
    now = 0
    have = .false.
    s = c_null_ptr
    st = ft_roots_new(roots)
    st = ft_roots_add_pem(roots, slurp("ca.pem"), added)
    st = ft_client_config_new(roots, cc)
    st = ft_server_config_new(slurp("cert.pem"), slurp("key.pem"), sc)
    st = ft_dtls_listener_new(sc, now, l)
    st = ft_dtls_client_new(cc, "ferro.test", version, now, c)
    do i = 1, 40
      now = now + 5
      do
        d = ft_dtls_poll_transmit(c, rs)
        if (rs /= FT_OK) exit
        if (have) then
          st = ft_dtls_handle_datagram(s, d, now)
        else
          k = ft_dtls_listener_accept(l, peer, d, now, reply, s)
          if (k == FT_REPLY) st = ft_dtls_handle_datagram(c, reply, now)
          if (k == FT_OK) have = .true.
        end if
      end do
      if (have) then
        do
          d = ft_dtls_poll_transmit(s, rs)
          if (rs /= FT_OK) exit
          st = ft_dtls_handle_datagram(c, d, now)
        end do
      end if
    end do
    call check(have, want//" listener produced a session")
    if (.not. have) return
    call check(.not. ft_dtls_handshaking(c) .and. .not. ft_dtls_handshaking(s) .and. ft_dtls_protocol(c) == want, want//" handshake completes")
    st = ft_dtls_write(c, "ping")
    do
      d = ft_dtls_poll_transmit(c, rs)
      if (rs /= FT_OK) exit
      st = ft_dtls_handle_datagram(s, d, now)
    end do
    d = ft_dtls_read(s, rs)
    call check(d == "ping" .and. rs == FT_OK, want//" data client->server")
    st = ft_dtls_close(c)
    do
      d = ft_dtls_poll_transmit(c, rs)
      if (rs /= FT_OK) exit
      st = ft_dtls_handle_datagram(s, d, now)
    end do
    d = ft_dtls_read(s, rs)
    call check(rs == FT_CLEAN_EOF, want//" clean EOF after close_notify")
    call ft_dtls_free(c); call ft_dtls_free(s); call ft_dtls_listener_free(l)
    call ft_client_config_free(cc); call ft_server_config_free(sc)
  end subroutine
end program test_ferrotls
