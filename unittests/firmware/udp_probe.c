/* As in messages_probe.c, link the real implementation into the test binary.
 * Expose the receive socket so the driver can remove its queue marker without
 * changing the emulator's last sender or introducing a USB message. */
#include "../../lib/emulator/udp.c"

int kkconfirm_receive_socket(void) { return usb_main.fd; }

void send_req_finished(void);
void fail_final_signature_write(void) {
  struct usb_socket saved = usb_main;
  usb_main.fd = -1;
  usb_main.fromlen = sizeof(usb_main.from);
  send_req_finished();
  usb_main = saved;
}
