//! Records on a name server that takes signed changes (RFC 2136).

use std::net::SocketAddr;
use std::time::SystemTime;

use cmx_dns::{Key, Message, Name, SignatureError, Update};

use super::{DnsError, ask};

pub(super) struct NameServer {
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) key: Key,
}

impl NameServer {
    /// Makes the change, or says why the server didn't.
    pub(super) async fn change(
        &self,
        zone: &Name,
        name: &Name,
        update: Update<'_>,
    ) -> Result<(), DnsError> {
        let unknown = |why: &dyn std::fmt::Display| {
            DnsError::Provider(format!("cannot find the name server {}: {why}", self.host))
        };
        let addresses = tokio::net::lookup_host((&*self.host, self.port));
        let addresses: Vec<_> = addresses.await.map_err(|e| unknown(&e))?.take(4).collect();
        let mut last = unknown(&"it has no address");
        for server in addresses {
            match self.change_at(server, zone, name, update).await {
                Err(e @ (DnsError::Unreachable { .. } | DnsError::Silent(_))) => last = e,
                done => return done,
            }
        }
        Err(last)
    }

    async fn change_at(
        &self,
        server: SocketAddr,
        zone: &Name,
        name: &Name,
        update: Update<'_>,
    ) -> Result<(), DnsError> {
        let id = ask::id();
        let mut message = update.message(id, zone, name);
        let signature = self.key.sign(&mut message, now());
        let bytes = ask::over_tcp(server, &message).await?;
        let nonsense = || DnsError::Nonsense(server);
        let answer = Message::parse(&bytes).map_err(|_| nonsense())?;
        if !answer.is_response || answer.id != id {
            return Err(nonsense());
        }
        let refused = |code| DnsError::Refused { server, code };
        match self.key.verify(&bytes, &answer, &signature, now()) {
            Ok(()) if answer.code == 0 => Ok(()),
            Err(SignatureError::Missing) | Ok(()) if answer.code != 0 => {
                Err(refused(answer.code.into()))
            }
            Err(SignatureError::Refused(code)) => Err(refused(code)),
            Err(why) => Err(DnsError::Signature { server, why }),
            Ok(()) => Err(nonsense()),
        }
    }
}

fn now() -> u64 {
    let since = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    since.map_or(0, |d| d.as_secs())
}
