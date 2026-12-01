/* A minimal PAM application for the tests in pam_host.rs: it loads the module through Linux-PAM,
 * as sudo or a login screen does, and prints what the module did.
 *
 *   host <config dir> <service> <user> <remote host or -> <with conversation: 1 or 0>
 *
 * It prints every message the module sent ("message <style> <text>"), then the code of
 * pam_authenticate ("authenticate <n>"). Every question is answered with an empty text. */
#include <security/pam_appl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int converse(int count, const struct pam_message **messages, struct pam_response **responses,
                    void *data) {
    (void)data;
    struct pam_response *answers = calloc((size_t)count, sizeof *answers);
    if (answers == NULL)
        return PAM_BUF_ERR;
    for (int i = 0; i < count; i++) {
        printf("message %d %s\n", messages[i]->msg_style, messages[i]->msg);
        if (messages[i]->msg_style == PAM_PROMPT_ECHO_OFF || messages[i]->msg_style == PAM_PROMPT_ECHO_ON)
            answers[i].resp = strdup("");
    }
    *responses = answers;
    return PAM_SUCCESS;
}

int main(int argc, char **argv) {
    if (argc != 6) {
        fprintf(stderr, "usage: host <config dir> <service> <user> <remote host or -> <1|0>\n");
        return 2;
    }
    /* "0" gives a conversation whose function is missing: the module must cope with that. */
    struct pam_conv conversation = {strcmp(argv[5], "1") == 0 ? converse : NULL, NULL};
    pam_handle_t *handle = NULL;
    int started = pam_start_confdir(argv[2], argv[3], &conversation, argv[1], &handle);
    if (started != PAM_SUCCESS) {
        fprintf(stderr, "pam_start_confdir: %d\n", started);
        return 2;
    }
    if (strcmp(argv[4], "-") != 0)
        pam_set_item(handle, PAM_RHOST, argv[4]);
    printf("authenticate %d\n", pam_authenticate(handle, 0));
    pam_end(handle, PAM_SUCCESS);
    return 0;
}
