//! K23: witness codes, as the KERI Foundation's witness (`witopnet`) takes them and keripy's
//! client sends them. The operator admits a controller on the admission port, the controller
//! gets its secret at `POST /aids`, and each event it posts carries a code in the
//! `Authorization` header. Without one the witness holds the event and signs nothing.

use openkeri::codes::{base32_decode, password};
use openkeri::endpoint::Endpoints;
use openkeri::event::{incept, rotate, Event, Format, Inception, Message, Rotation};
use openkeri::http::{self, Request, Response};
use openkeri::keys::{key_digest, Signer};
use openkeri::mailbox::Mailbox;
use openkeri::routed::Heading;
use openkeri::threshold::Threshold;
use openkeri::witness::Witness;

const NOW: &str = "2026-12-13T10:00:00.000000+00:00";
const URL: &str = "https://w1.keri.example/";

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

struct Host {
    witness: Witness,
    endpoints: Endpoints,
    mailbox: Mailbox,
}

impl Host {
    fn new() -> Self {
        let mut host = Self {
            witness: Witness::new(Signer::from_seed(&[101; 32], false)).unwrap(),
            endpoints: Endpoints::new(),
            mailbox: Mailbox::new(),
        };
        host.witness.codes.require(true);
        // The witness's own signed reply that gives its URL, as openkeri-serve makes it.
        let pre = host.witness.pre().to_string();
        let heading = Heading {
            sender: &pre,
            dt: NOW,
            route: "",
        };
        let reply = Endpoints::location_reply(heading, &pre, "https", URL, Format::V1).unwrap();
        let mut message = Message::new(reply.clone(), vec![]);
        message.receipts.push((pre, host.witness.sign(&reply.raw)));
        host.endpoints.process(&message, &host.witness.log).unwrap();
        host
    }

    fn answer(&mut self, request: &Request) -> Response {
        http::witness(
            &mut self.witness,
            &mut self.endpoints,
            &mut self.mailbox,
            request,
            NOW,
        )
    }

    fn admission(&mut self, request: &Request) -> Response {
        http::witness_admission(&mut self.witness, request, &[URL.into()], NOW)
    }
}

fn inception(controller: &Signer, witness: &str) -> Message {
    let terms = Inception {
        witnesses: vec![witness.to_string()],
        witness_threshold: 1,
        ..Inception::single(
            &controller.public_key(),
            &key_digest(&signer(9).public_key()),
        )
    };
    let event: Event = incept(&terms).unwrap();
    Message::new(event.clone(), vec![controller.sign_indexed(&event.raw, 0)])
}

/// `POST /aids` as keripy's `kli witness authenticate` sends it: a multipart form whose `kel`
/// field holds the log as a CESR stream.
fn aids_request(kel: &[u8]) -> Request {
    let boundary = "----keripyBoundary7MA4YWxkTrZu0gW";
    let mut body = Vec::new();
    body.extend(
        format!("--{boundary}\r\nContent-Disposition: form-data; name=\"kel\"\r\n\r\n").as_bytes(),
    );
    body.extend(kel);
    body.extend(format!("\r\n--{boundary}--\r\n").as_bytes());
    Request {
        method: "POST".into(),
        path: "/aids".into(),
        headers: vec![(
            "Content-Type".into(),
            format!("multipart/form-data; boundary={boundary}"),
        )],
        body,
    }
}

fn json(response: &Response) -> serde_json::Value {
    serde_json::from_slice(&response.body).unwrap()
}

fn receipts_request(message: &Message, code: Option<&str>) -> Request {
    let mut request = http::post(message, None, "/receipts").unwrap();
    if let Some(code) = code {
        request.headers.push(("Authorization".into(), code.into()));
    }
    request
}

#[test]
fn an_admitted_controller_gets_its_secret_and_its_events_receipted_with_codes() {
    let mut host = Host::new();
    let own = host.witness.pre().to_string();
    let controller = signer(1);
    let icp = inception(&controller, &own);
    let pre = icp.event.pre().to_string();

    // Not admitted: no secret.
    let refused = host.answer(&aids_request(&icp.encode_bytes().unwrap()));
    assert_eq!(refused.status, 400, "{}", refused.reason());

    // Admitted on the admission port.
    let health = host.admission(&Request::get("/health"));
    assert_eq!(health.status, 204);
    let admit = Request {
        method: "POST".into(),
        path: "/witnesses".into(),
        headers: vec![("Content-Type".into(), "application/json".into())],
        body: serde_json::json!({ "aid": pre }).to_string().into_bytes(),
    };
    let admitted = host.admission(&admit);
    assert_eq!(admitted.status, 200);
    let body = json(&admitted);
    assert_eq!(body["cid"], pre.as_str());
    assert_eq!(body["eid"], own.as_str());
    assert_eq!(
        body["oobis"][0],
        format!("https://w1.keri.example/oobi/{own}/controller")
    );

    // The public port never admits.
    let public = host.answer(&admit);
    assert_ne!(public.status, 200);

    // The secret, sealed to the controller's key.
    let registered = host.answer(&aids_request(&icp.encode_bytes().unwrap()));
    assert_eq!(registered.status, 200, "{}", registered.reason());
    let body = json(&registered);
    assert_eq!(
        body["oobi"],
        format!("https://w1.keri.example/oobi/{own}/controller")
    );
    assert!(body.get("totps").is_none());
    let opened = controller.decrypt(body["totp"].as_str().unwrap()).unwrap();
    let text = openkeri::cesr::decode_as("A", std::str::from_utf8(&opened).unwrap()).unwrap();
    let key = base32_decode(std::str::from_utf8(&text).unwrap()).unwrap();

    // Without a code the event is held and not signed.
    let refused = host.answer(&receipts_request(&icp, None));
    assert_eq!(refused.status, 401);
    let wrong = host.answer(&receipts_request(&icp, Some(&format!("000000#{NOW}"))));
    assert_eq!(wrong.status, 401);

    // With the code of the time it names, it is receipted.
    let step = (openkeri::cesr::instant(NOW).unwrap() / 1_000_000 / 30) as u64;
    let code = format!("{}#{NOW}", password(&key, step));
    // The same header from the secret alone, as a tool with no store makes it (the recovery page).
    let secret = std::str::from_utf8(&text).unwrap();
    assert_eq!(openkeri::codes::authorization(secret, NOW).unwrap(), code);
    let asked: serde_json::Value = serde_json::from_str(&openkeri::api::call(
        "codes.authorization",
        &serde_json::json!({ "secret": secret, "dt": NOW }).to_string(),
    ))
    .unwrap();
    assert_eq!(asked["authorization"], code.as_str(), "{asked}");
    let receipted = host.answer(&receipts_request(&icp, Some(&code)));
    assert_eq!(receipted.status, 200, "{}", receipted.reason());

    // Withdrawn, the controller's codes no longer count.
    let list = host.admission(&Request::get("/witnesses"));
    assert_eq!(json(&list)[0]["registered"], true);
    let withdraw = Request {
        method: "DELETE".into(),
        path: format!("/witnesses/{pre}"),
        headers: vec![],
        body: vec![],
    };
    assert_eq!(host.admission(&withdraw).status, 204);
    assert_eq!(host.admission(&withdraw).status, 404);
    assert_eq!(
        host.answer(&receipts_request(&icp, Some(&code))).status,
        401
    );
}

#[test]
fn a_witness_without_codes_answers_as_before() {
    let mut host = Host::new();
    host.witness.codes.require(false);
    let icp = inception(&signer(2), host.witness.pre());
    let refused = host.answer(&aids_request(&icp.encode_bytes().unwrap()));
    assert_eq!(refused.status, 404);
    let receipted = host.answer(&receipts_request(&icp, None));
    assert_eq!(receipted.status, 200, "{}", receipted.reason());
}

#[test]
fn an_unsigned_inception_gets_no_secret() {
    let mut host = Host::new();
    let icp = Message::new(inception(&signer(4), host.witness.pre()).event, vec![]);
    host.witness.codes.admit(icp.event.pre(), NOW);
    let refused = host.answer(&aids_request(&icp.encode_bytes().unwrap()));
    assert_eq!(refused.status, 400, "{}", refused.reason());
}

/// An identifier made with no witnesses adds one by rotation, as a controller that switches
/// witnesses on later does. As in witopnet, it registers before its inception names the
/// witness, here with a secret of its own (the form's `secret`), and the rotation that adds the
/// witness is the first event that needs a code.
#[test]
fn an_identifier_that_adds_the_witness_by_rotation_registers_and_gets_its_rotation_receipted() {
    let mut host = Host::new();
    let own = host.witness.pre().to_string();
    let (first, second, third) = (signer(5), signer(6), signer(7));
    let terms = Inception::single(&first.public_key(), &key_digest(&second.public_key()));
    let event = incept(&terms).unwrap();
    let icp = Message::new(event.clone(), vec![first.sign_indexed(&event.raw, 0)]);
    let pre = icp.event.pre().to_string();
    host.witness.codes.admit(&pre, NOW);

    let secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    let mut request = aids_request(&icp.encode_bytes().unwrap());
    let boundary = "----keripyBoundary7MA4YWxkTrZu0gW";
    let end = format!("--{boundary}--\r\n");
    let at = request.body.len() - end.len();
    request.body.splice(
        at..at,
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"secret\"\r\n\r\n{secret}\r\n"
        )
        .into_bytes(),
    );
    let registered = host.answer(&request);
    assert_eq!(registered.status, 200, "{}", registered.reason());

    // The witness is given the log so far, then the rotation that adds it.
    let given = host.answer(&http::post(&icp, None, "/").unwrap());
    assert!(given.status < 300, "{}", given.reason());
    let rotation = rotate(&Rotation {
        pre: pre.clone(),
        sn: 1,
        prior: icp.event.said().to_string(),
        keys: vec![second.public_key()],
        threshold: Threshold::Simple(1),
        next: vec![key_digest(&third.public_key())],
        next_threshold: Threshold::Simple(1),
        witness_threshold: 1,
        cuts: vec![],
        adds: vec![own],
        data: vec![],
        delegated: false,
        config: vec![],
    })
    .unwrap();
    let rot = Message::new(
        rotation.clone(),
        vec![second.sign_indexed(&rotation.raw, 0)],
    );
    assert_eq!(host.answer(&receipts_request(&rot, None)).status, 401);
    let key = base32_decode(secret).unwrap();
    let step = (openkeri::cesr::instant(NOW).unwrap() / 1_000_000 / 30) as u64;
    let code = format!("{}#{NOW}", password(&key, step));
    let receipted = host.answer(&receipts_request(&rot, Some(&code)));
    assert_eq!(receipted.status, 200, "{}", receipted.reason());
}
