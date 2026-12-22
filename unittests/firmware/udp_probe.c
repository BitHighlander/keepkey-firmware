/* As in messages_probe.c, link the real implementation into the test binary.
 * Expose the receive socket so the driver can remove its queue marker without
 * changing the emulator's last sender or introducing a USB message. */
#include <stdbool.h>

#define emulatorSocketWrite kk_test_socket_write
#include "../../lib/emulator/udp.c"
#undef emulatorSocketWrite

/* Drop exactly one main-interface packet. Later replies still reach the
 * client, so a failed write cannot hide an unwanted follow-up response. */
static bool fail_next_write;
void kk_test_fail_next_write(void) { fail_next_write = true; }
size_t emulatorSocketWrite(int iface, const void* buffer, size_t size) {
  if (iface == 0 && fail_next_write) {
    fail_next_write = false;
    return 0;
  }
  return kk_test_socket_write(iface, buffer, size);
}

int kkconfirm_receive_socket(void) { return usb_main.fd; }

void send_req_finished(void);
void fail_final_signature_write(void) {
  struct usb_socket saved = usb_main;
  usb_main.fd = -1;
  usb_main.fromlen = sizeof(usb_main.from);
  send_req_finished();
  usb_main = saved;
}
