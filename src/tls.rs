use std::io;

use openssl::ssl::{SslAcceptor, SslAcceptorBuilder, SslFiletype, SslMethod};

use crate::config::{DockerHttp, TlsConfig};

/// TLS listeners always use secure cookies, regardless of forwarding headers.
/// A loopback HTTP listener may sit behind a local HTTPS proxy; that proxy must
/// overwrite Forwarded/X-Forwarded-Proto rather than pass client values through.
pub fn request_uses_https(request: &actix_web::HttpRequest) -> bool {
    let Some(config) = request.app_data::<actix_web::web::Data<TlsConfig>>() else {
        return true;
    };
    config.enabled
        || match config.docker_http {
            DockerHttp::Disabled => request.connection_info().scheme() == "https",
            DockerHttp::Local => false,
            DockerHttp::ReverseProxy => docker_proxy_uses_https(request, config),
        }
}

fn docker_proxy_uses_https(request: &actix_web::HttpRequest, config: &TlsConfig) -> bool {
    let Some(expected_ip) = config.proxy_peer.parse::<std::net::IpAddr>().ok() else {
        return false;
    };
    let mut protocol = request.headers().get_all("x-forwarded-proto");
    request
        .peer_addr()
        .is_some_and(|peer| peer.ip().to_canonical() == expected_ip.to_canonical())
        && protocol.next().is_some_and(|value| value == "https")
        && protocol.next().is_none()
}

pub(crate) fn docker_http_request_allowed(request: &actix_web::HttpRequest) -> bool {
    let Some(config) = request.app_data::<actix_web::web::Data<TlsConfig>>() else {
        return true;
    };
    match config.docker_http {
        DockerHttp::Disabled => true,
        DockerHttp::Local => request
            .headers()
            .get(actix_web::http::header::HOST)
            .and_then(|host| host.to_str().ok())
            .filter(|host| !host.contains(['/', '\\', '?', '#', '@']))
            .and_then(|host| reqwest::Url::parse(&format!("http://{host}/")).ok())
            .is_some_and(|url| {
                url.host_str().is_some_and(|host| {
                    host == "localhost"
                        || host
                            .trim_start_matches('[')
                            .trim_end_matches(']')
                            .parse::<std::net::IpAddr>()
                            .is_ok_and(|ip| ip.is_loopback())
                })
            }),
        DockerHttp::ReverseProxy => {
            docker_proxy_uses_https(request, config)
                || (request.path() == "/healthz"
                    && request
                        .peer_addr()
                        .is_some_and(|peer| peer.ip().is_loopback()))
        }
    }
}

pub fn build_acceptor(config: &TlsConfig) -> io::Result<SslAcceptorBuilder> {
    let mut tls = SslAcceptor::mozilla_intermediate(SslMethod::tls_server())
        .map_err(|error| io::Error::other(format!("创建 TLS 接收器失败: {error}")))?;

    tls.set_private_key_file(&config.private_key_file, SslFiletype::PEM)
        .map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "读取 TLS 私钥文件 {} 失败: {error}",
                    config.private_key_file.display()
                ),
            )
        })?;
    tls.set_certificate_chain_file(&config.certificate_chain_file)
        .map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "读取 TLS 证书链文件 {} 失败: {error}",
                    config.certificate_chain_file.display()
                ),
            )
        })?;
    tls.check_private_key().map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("TLS 证书与私钥不匹配: {error}"),
        )
    })?;

    Ok(tls)
}

#[cfg(test)]
mod tests {
    use super::{build_acceptor, request_uses_https};
    use crate::config::TlsConfig;
    use std::path::PathBuf;

    #[test]
    fn docker_http_validates_local_host_and_proxy_identity() {
        use super::{DockerHttp, docker_http_request_allowed};
        use actix_web::{test::TestRequest, web};

        let local = TlsConfig {
            enabled: false,
            certificate_chain_file: PathBuf::new(),
            private_key_file: PathBuf::new(),
            docker_http: DockerHttp::Local,
            proxy_peer: String::new(),
        };
        for (host, allowed) in [
            ("127.0.0.1:9999", true),
            ("[::1]:9999", true),
            ("localhost", true),
            ("unexpected.example", false),
        ] {
            let req = TestRequest::default()
                .app_data(web::Data::new(local.clone()))
                .insert_header(("host", host))
                .insert_header(("x-forwarded-proto", "https"))
                .to_http_request();
            assert_eq!(docker_http_request_allowed(&req), allowed);
            assert!(!request_uses_https(&req));
        }
        let proxy = TlsConfig {
            docker_http: DockerHttp::ReverseProxy,
            proxy_peer: "172.30.0.2".into(),
            ..local
        };
        for (peer, path, allowed, secure) in [
            ("172.30.0.2:12000", "/", true, true),
            ("172.30.0.3:12000", "/", false, false),
            ("127.0.0.1:12000", "/healthz", true, false),
        ] {
            let req = TestRequest::with_uri(path)
                .app_data(web::Data::new(proxy.clone()))
                .peer_addr(peer.parse().unwrap())
                .insert_header(("x-forwarded-proto", "https"))
                .to_http_request();
            assert_eq!(docker_http_request_allowed(&req), allowed);
            assert_eq!(request_uses_https(&req), secure);
        }
    }

    #[test]
    fn secure_response_policy_preserves_tls_and_supports_local_http() {
        for (enabled, forwarded_proto, expected) in [
            (true, "http", true),
            (true, "https", true),
            (false, "http", false),
            (false, "https", true),
        ] {
            let request = actix_web::test::TestRequest::default()
                .app_data(actix_web::web::Data::new(TlsConfig {
                    enabled,
                    certificate_chain_file: PathBuf::new(),
                    private_key_file: PathBuf::new(),
                    docker_http: crate::config::DockerHttp::Disabled,
                    proxy_peer: String::new(),
                }))
                .insert_header(("x-forwarded-proto", forwarded_proto))
                .to_http_request();
            assert_eq!(request_uses_https(&request), expected);
        }
        let request = actix_web::test::TestRequest::default().to_http_request();
        assert!(request_uses_https(&request));
    }

    #[actix_web::test]
    async fn http_responses_omit_hsts_and_preserve_other_security_headers() {
        use actix_web::{App, HttpResponse, http::header, test, web};

        for enabled in [false, true] {
            let app = test::init_service(
                App::new()
                    .app_data(web::Data::new(TlsConfig {
                        enabled,
                        certificate_chain_file: PathBuf::new(),
                        private_key_file: PathBuf::new(),
                        docker_http: crate::config::DockerHttp::Disabled,
                        proxy_peer: String::new(),
                    }))
                    .wrap(crate::middlewares::hmiddleware::SHeaderM)
                    .default_service(web::to(|| async { HttpResponse::Ok().finish() })),
            )
            .await;
            let response =
                test::call_service(&app, test::TestRequest::default().to_request()).await;
            assert_eq!(
                response
                    .headers()
                    .contains_key(header::STRICT_TRANSPORT_SECURITY),
                enabled
            );
            assert_eq!(
                response.headers().get(header::X_FRAME_OPTIONS).unwrap(),
                "DENY"
            );
            assert_eq!(
                response
                    .headers()
                    .get(header::X_CONTENT_TYPE_OPTIONS)
                    .unwrap(),
                "nosniff"
            );
            assert!(
                response
                    .headers()
                    .contains_key(header::CONTENT_SECURITY_POLICY)
            );
        }
    }

    #[test]
    fn missing_private_key_error_contains_configured_path() {
        let config = TlsConfig {
            enabled: true,
            certificate_chain_file: PathBuf::from("missing-cert.pem"),
            private_key_file: PathBuf::from("missing-key.pem"),
            docker_http: crate::config::DockerHttp::Disabled,
            proxy_peer: String::new(),
        };

        let error = match build_acceptor(&config) {
            Ok(_) => panic!("missing TLS files must fail"),
            Err(error) => error,
        };

        assert!(error.to_string().contains("missing-key.pem"));
    }
}
