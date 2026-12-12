/*
 * BMP over TLS (draft-hmntsharma-grow-bmp-over-tls) for the collector side.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License v1.0 which accompanies this distribution,
 * and is available at http://www.eclipse.org/legal/epl-v10.html
 *
 */

#include "BMPTls.h"

#include <cerrno>
#include <cstring>
#include <sys/socket.h>
#include <sys/time.h>

#ifdef HAVE_BMP_TLS

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

// TLS 1.3 AEAD suites only: the draft rules out integrity-only suites
#define BMP_TLS_CIPHERSUITES \
    "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256"

namespace {

    std::string ssl_error(const char *what) {
        unsigned long e, last = 0;
        char buf[256];

        while ((e = ERR_get_error()))
            last = e;

        std::string msg(what);
        if (last) {
            ERR_error_string_n(last, buf, sizeof(buf));
            msg += ": ";
            msg += buf;
        }
        return msg;
    }

    SSL_CTX *make_ctx(const Config &cfg, std::string &err) {
        ERR_clear_error();

        SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
        if (!ctx) {
            err = ssl_error("cannot create TLS context");
            return NULL;
        }

        if (!SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) or
                !SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) or
                !SSL_CTX_set_ciphersuites(ctx, BMP_TLS_CIPHERSUITES)) {
            err = ssl_error("cannot restrict TLS to 1.3");
        } else if (SSL_CTX_use_certificate_chain_file(ctx, cfg.tls_cert_file.c_str()) != 1) {
            err = ssl_error("cannot load certificate");
        } else if (SSL_CTX_use_PrivateKey_file(ctx, cfg.tls_key_file.c_str(), SSL_FILETYPE_PEM) != 1) {
            err = ssl_error("cannot load private key");
        } else if (SSL_CTX_check_private_key(ctx) != 1) {
            err = ssl_error("private key does not match certificate");
        } else if (SSL_CTX_load_verify_locations(ctx, cfg.tls_ca_file.c_str(), NULL) != 1) {
            err = ssl_error("cannot load CA file");
        } else {
            // mutual authentication: routers must present a certificate
            SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);

            // a fresh context per connection makes resumption pointless; this
            // also rules out 0-RTT early data
            SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
            SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
            SSL_CTX_set_max_early_data(ctx, 0);
            return ctx;
        }

        SSL_CTX_free(ctx);
        return NULL;
    }

    void set_timeout(int sock, int seconds) {
        struct timeval tv;
        tv.tv_sec = seconds;
        tv.tv_usec = 0;
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }
}

bool BMPTls::supported() {
    return true;
}

bool BMPTls::check_config(const Config &cfg, std::string &err) {
    SSL_CTX *ctx = make_ctx(cfg, err);
    if (!ctx)
        return false;
    SSL_CTX_free(ctx);
    return true;
}

bool BMPTls::accept(BMPListener::ClientInfo &client, const Config &cfg, std::string &info) {
    SSL_CTX *ctx = make_ctx(cfg, info);
    if (!ctx)
        return false;

    SSL *ssl = SSL_new(ctx);
    SSL_CTX_free(ctx);
    if (!ssl or SSL_set_fd(ssl, client.c_sock) != 1) {
        info = ssl_error("cannot create TLS session");
        if (ssl)
            SSL_free(ssl);
        return false;
    }

    // bound the handshake so a silent client can't hold the thread
    set_timeout(client.c_sock, cfg.tls_handshake_timeout);

    ERR_clear_error();
    errno = 0;
    int ret = SSL_accept(ssl);
    if (ret != 1) {
        int sslerr = SSL_get_error(ssl, ret);
        long verify = SSL_get_verify_result(ssl);

        if (verify != X509_V_OK) {
            info = "certificate verification failed: ";
            info += X509_verify_cert_error_string(verify);
            ERR_clear_error();
        } else if (sslerr == SSL_ERROR_WANT_READ or sslerr == SSL_ERROR_WANT_WRITE or
                   (sslerr == SSL_ERROR_SYSCALL and (errno == EAGAIN or errno == EWOULDBLOCK))) {
            // SO_RCVTIMEO/SO_SNDTIMEO expired on the blocking socket
            info = "TLS handshake timed out";
            ERR_clear_error();
        } else if (sslerr == SSL_ERROR_SYSCALL and errno) {
            info = std::string("TLS handshake: ") + strerror(errno);
        } else if (sslerr == SSL_ERROR_SYSCALL or sslerr == SSL_ERROR_ZERO_RETURN) {
            info = "TLS handshake: connection closed by router";
        } else {
            int saved_errno = errno;

            info = ssl_error("TLS handshake failed");
            if (info == "TLS handshake failed")
                info += " (ssl error " + std::to_string(sslerr) + ", errno " +
                        std::to_string(saved_errno) + ")";
        }
        SSL_free(ssl);
        return false;
    }

    set_timeout(client.c_sock, 0);

    char subject[256] = "-";
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    X509 *cert = SSL_get1_peer_certificate(ssl);
#else
    X509 *cert = SSL_get_peer_certificate(ssl);
#endif
    if (cert) {
        X509_NAME_oneline(X509_get_subject_name(cert), subject, sizeof(subject));
        X509_free(cert);
    }

    info = std::string(SSL_get_version(ssl)) + " " + SSL_get_cipher_name(ssl) +
           " router " + subject;
    client.ssl = ssl;
    return true;
}

ssize_t BMPTls::read(BMPListener::ClientInfo &client, void *buf, size_t len) {
    SSL *ssl = static_cast<SSL *>(client.ssl);
    size_t nread;

    ERR_clear_error();
    errno = 0;
    if (SSL_read_ex(ssl, buf, len, &nread))
        return nread;

    switch (SSL_get_error(ssl, 0)) {
        case SSL_ERROR_ZERO_RETURN:         // close_notify from the router
            return 0;
        case SSL_ERROR_SYSCALL:
            return errno ? -1 : 0;
        default:
            return -1;
    }
}

bool BMPTls::pending(BMPListener::ClientInfo &client) {
    return client.ssl and SSL_pending(static_cast<SSL *>(client.ssl)) > 0;
}

void BMPTls::free(BMPListener::ClientInfo &client) {
    if (client.ssl) {
        SSL_free(static_cast<SSL *>(client.ssl));
        client.ssl = NULL;
    }
}

#else /* !HAVE_BMP_TLS */

bool BMPTls::supported() {
    return false;
}

bool BMPTls::check_config(const Config &cfg, std::string &err) {
    err = "openbmpd was built without OpenSSL, BMP over TLS is not available";
    return false;
}

bool BMPTls::accept(BMPListener::ClientInfo &client, const Config &cfg, std::string &info) {
    info = "BMP over TLS is not available";
    return false;
}

ssize_t BMPTls::read(BMPListener::ClientInfo &client, void *buf, size_t len) {
    errno = ENOTSUP;
    return -1;
}

bool BMPTls::pending(BMPListener::ClientInfo &client) {
    return false;
}

void BMPTls::free(BMPListener::ClientInfo &client) {
}

#endif /* HAVE_BMP_TLS */
