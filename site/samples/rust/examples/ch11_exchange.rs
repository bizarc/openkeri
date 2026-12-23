// Chapter 11: exchange. An introduction by URL is proven with signed replies.
// A query and a reply are checked against their senders' logs. A credential
// passes from its holder to a verifier in five signed messages. The crate
// opens no connection: each message is passed by hand.

use openkeri::acdc::{credential_as, Terms};
use openkeri::endpoint::{Endpoints, Oobi};
use openkeri::event::{incept, interact, Event, Format, Inception, Message};
use openkeri::ipex::{self, Envelope, Ipex, Issuance};
use openkeri::kel::Log;
use openkeri::keys::{key_digest, Signer};
use openkeri::registry;
use openkeri::routed::{self, Checked, Heading};
use openkeri::said::{Kind, Sad};
use openkeri::seal::Seal;
use openkeri::tel;
use openkeri::verify::Held;
use serde_json::{json, Value};

const DT: &str = "2027-03-15T00:00:00.000000+00:00";

/// One party: its key, its identifier, and the place of its latest event.
struct Party {
    key: Signer,
    pre: String,
    sn: u128,
    prior: String,
    /// The establishment event whose keys sign: its sequence number and digest.
    est: (u128, String),
}

impl Party {
    /// A party with one key, whose inception every log in this sample holds.
    fn new(n: u8, log: &mut Log) -> openkeri::Result<Self> {
        let key = Signer::from_seed(&[n; 32], true);
        let next = Signer::from_seed(&[n + 1; 32], true);
        let icp = incept(&Inception::single(
            &key.public_key(),
            &key_digest(&next.public_key()),
        ))?;
        log.process(Message::new(
            icp.clone(),
            vec![key.sign_indexed(&icp.raw, 0)],
        ))?;
        Ok(Self {
            key,
            pre: icp.pre().to_string(),
            sn: 0,
            prior: icp.said().to_string(),
            est: (0, icp.said().to_string()),
        })
    }

    /// The message with this party's signature, and a reference to the keys that made it.
    fn sign(&self, event: &Event) -> Message {
        let mut message = Message::new(event.clone(), vec![]);
        message.endorse(
            self.pre.clone(),
            Some(self.est.clone()),
            vec![self.key.sign_indexed(&event.raw, 0)],
        );
        message
    }

    fn heading<'a>(&'a self, route: &'a str) -> Heading<'a> {
        Heading {
            sender: &self.pre,
            dt: DT,
            route,
        }
    }
}

fn map(value: Value) -> Sad {
    value.as_object().expect("a map").clone()
}

/// Who a checked message is by, as short text.
fn by(checked: &Checked, parties: &[(&str, &Party)]) -> String {
    match checked {
        Checked::Waits(why) => format!("waits: {why}"),
        Checked::By(authors) => authors
            .iter()
            .map(|a| {
                parties
                    .iter()
                    .find(|(_, p)| p.pre == a.pre)
                    .map_or("another party", |(name, _)| name)
            })
            .collect::<Vec<_>>()
            .join(", "),
    }
}

fn main() -> openkeri::Result<()> {
    let format = Format::v2(Kind::Json);
    let mut log = Log::new();
    let mut college = Party::new(1, &mut log)?;
    let holder = Party::new(11, &mut log)?;
    let employer = Party::new(21, &mut log)?;
    let agent = Party::new(31, &mut log)?;
    let names = [
        ("the college", &college),
        ("the holder", &holder),
        ("the employer", &employer),
        ("the agent", &agent),
    ];

    // ---- an introduction by URL ----

    // The employer is given a URL that says: the holder is reached through an agent, here.
    let intro = Oobi::parse(&format!(
        "https://old.example.com/oobi/{}/agent",
        holder.pre
    ))?;
    let mut endpoints = Endpoints::new();
    println!("the introduction names  {:?}", intro.role.as_deref());
    println!(
        "proven, URL alone       {}",
        intro.proven(&endpoints, &log)?.len()
    );

    // The holder signs: this identifier is my agent.
    let role = Endpoints::role_reply(
        holder.heading(""),
        &holder.pre,
        "agent",
        &agent.pre,
        true,
        format,
    )?;
    endpoints.process(&holder.sign(&role), &log)?;
    println!(
        "proven, the role signed {}",
        intro.proven(&endpoints, &log)?.len()
    );

    // The agent signs: I am at this address.
    let location = Endpoints::location_reply(
        agent.heading(""),
        &agent.pre,
        "https",
        "https://new.example.com/agent",
        format,
    )?;
    endpoints.process(&agent.sign(&location), &log)?;
    let proven = intro.proven(&endpoints, &log)?;
    println!("proven, both signed     {}", proven.len());
    println!("the address proven      {}", proven[0].url);

    // The same role reply signed by the employer is refused: it is not the holder's to give.
    match endpoints.process(&employer.sign(&role), &log) {
        Ok(_) => println!("a role signed by another  taken"),
        Err(refused) => println!("a role signed by another  refused: {refused}"),
    }

    // ---- a query and a reply ----

    let query = routed::query(
        employer.heading("/degrees"),
        "/answers",
        map(json!({ "i": holder.pre })),
        format,
    )?;
    println!("a query has the type    {}", query.ilk());
    println!(
        "the query is by         {}",
        by(&routed::authenticate(&employer.sign(&query), &log)?, &names)
    );
    let reply = routed::reply(
        holder.heading("/answers"),
        map(json!({ "degree": "BSc Mathematics" })),
        format,
    )?;
    println!(
        "the reply is by         {}",
        by(&routed::authenticate(&holder.sign(&reply), &log)?, &names)
    );
    // A reply that names the holder as its sender, signed by the employer.
    match routed::authenticate(&employer.sign(&reply), &log) {
        Ok(checked) => println!("a forged reply          {}", by(&checked, &names)),
        Err(refused) => println!("a forged reply          refused: {refused}"),
    }
    // A reply with no signature.
    match routed::authenticate(&Message::new(reply.clone(), vec![]), &log) {
        Ok(checked) => println!("an unsigned reply       {}", by(&checked, &names)),
        Err(refused) => println!("an unsigned reply       refused: {refused}"),
    }

    // ---- the credential exchange protocol ----

    // The college issues a degree to the holder, with a rule, by a seal in its log.
    let degree = credential_as(
        &Terms {
            issuer: college.pre.clone(),
            schema: "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q".into(),
            recipient: Some(holder.pre.clone()),
            nonce: Some("0ABhY2Rjc3BlY3dvcmtyYXdh".into()),
            dt: DT.into(),
            data: map(json!({ "degree": "BSc Mathematics" })),
            rules: Some(
                json!({ "d": "", "use": { "l": "Not to be passed on without these terms." } }),
            ),
            ..Terms::default()
        },
        format,
    )?;
    let ixn = interact(
        &college.pre,
        college.sn + 1,
        &college.prior,
        vec![Seal::digest(degree.said())?.to_json()],
    )?;
    log.process(Message::new(
        ixn.clone(),
        vec![college.key.sign_indexed(&ixn.raw, 0)],
    ))?;
    college.sn += 1;
    college.prior = ixn.said().to_string();

    let to_holder = Envelope {
        from: &employer.pre,
        to: &holder.pre,
        dt: DT,
        note: "",
        format: Format::V1,
        nonce: "",
    };
    let to_employer = Envelope {
        from: &holder.pre,
        to: &employer.pre,
        ..to_holder
    };
    let mut exchange = Ipex::new();

    // apply: the employer says what it wants.
    let apply = ipex::apply(&to_holder, json!(degree.schema()), json!({ "degree": "" }))?;
    exchange.accept(&employer.sign(&apply), &log)?;

    // offer: the holder shows a metadata form. It commits to the schema and the rules, and
    // its digest is not the degree's.
    let metadata = degree.metadata(true)?;
    println!(
        "the offer shows the degree's digest  {}",
        metadata.said() == degree.said()
    );
    let offer = ipex::offer(&to_employer, &metadata, Some(&apply))?;
    exchange.accept(&holder.sign(&offer), &log)?;

    // agree: the employer signs a message that holds the offer's digest.
    let agree = ipex::agree(&to_holder, &offer)?;
    exchange.accept(&employer.sign(&agree), &log)?;

    // grant: the holder hands over the degree itself.
    let grant = ipex::grant(&to_employer, &degree, &Issuance::default(), Some(&agree))?;
    exchange.accept(&holder.sign(&grant), &log)?;

    // The employer verifies what it was granted against the college's log.
    let (v1, states) = (tel::Registries::new(), registry::Registries::new());
    let report = exchange.verify(
        grant.said(),
        &Held {
            log: &log,
            registries: &v1,
            states: &states,
            credentials: &|_| None,
            schemas: None,
        },
    )?;
    println!(
        "the granted degree verifies          {} {:?}",
        report.ok, report.problems
    );

    // admit: the employer confirms.
    let admit = ipex::admit(&to_holder, &grant)?;
    exchange.accept(&employer.sign(&admit), &log)?;
    let routes: Vec<&str> = exchange
        .thread(admit.said())
        .iter()
        .filter_map(|e| e.ked["r"].as_str())
        .collect();
    println!("the exchange                         {routes:?}");

    // A message is answered once.
    let again = ipex::admit(
        &Envelope {
            note: "again",
            ..to_holder
        },
        &grant,
    )?;
    match exchange.accept(&employer.sign(&again), &log) {
        Ok(_) => println!("a second admit                       taken"),
        Err(refused) => println!("a second admit                       refused: {refused}"),
    }
    Ok(())
}
