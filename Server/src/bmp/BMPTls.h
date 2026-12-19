/*
 * BMP over TLS (draft-hmntsharma-grow-bmp-over-tls) for the collector side.
 *
 * The collector is the TLS server: routers connect with "bmp connect ... tls"
 * and both sides authenticate with certificates (mutual TLS 1.3).
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License v1.0 which accompanies this distribution,
 * and is available at http://www.eclipse.org/legal/epl-v10.html
 *
 */

#ifndef BMPTLS_H_
#define BMPTLS_H_

#include <string>
#include <sys/types.h>

#include "Config.h"
#include "BMPListener.h"

namespace BMPTls {

    /**
     * True when the collector was built with OpenSSL
     */
    bool supported();

    /**
     * Load and check the TLS configuration (certificate, key, CA file).
     *
     * Called at startup so that a broken configuration fails early.  A new
     * context is built for every connection afterwards, so renewed files are
     * picked up without a restart.
     *
     * \param [in]  cfg     Loaded configuration
     * \param [out] err     Error description on failure
     *
     * \return True if the configuration can be used
     */
    bool check_config(const Config &cfg, std::string &err);

    /**
     * Run the TLS handshake on an accepted client socket (blocking, bounded
     * by cfg.tls_handshake_timeout).  On success client.ssl is set.
     *
     * \param [in,out] client   Accepted client
     * \param [in]  cfg         Loaded configuration
     * \param [out] info        TLS version, cipher and router certificate subject,
     *                          or the error description on failure
     *
     * \return True if the router authenticated successfully
     */
    bool accept(BMPListener::ClientInfo &client, const Config &cfg, std::string &info);

    /**
     * read() replacement: >0 bytes read, 0 when the router closed the session,
     * -1 on error.
     */
    ssize_t read(BMPListener::ClientInfo &client, void *buf, size_t len);

    /**
     * True if decrypted data is already buffered, i.e. poll() on the socket
     * would not report it.
     */
    bool pending(BMPListener::ClientInfo &client);

    /**
     * Free the TLS session.  The socket itself is not closed.
     */
    void free(BMPListener::ClientInfo &client);
}

#endif /* BMPTLS_H_ */
