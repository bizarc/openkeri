// Chapter 16: three witnesses served over HTTP on this machine, a controller
// that finds them by URL and gathers their receipts, and a validator that
// asks one witness for the log.
use std::sync::Arc;
use std::time::Duration;

use openkeri::endpoint::{Endpoints, Oobi};
use openkeri::event::{incept, Format, Inception, Message};
use openkeri::http::Introduced;
use openkeri::kel::{Log, Source};
use openkeri::keys::{key_digest, Signer};
use openkeri::routed::Heading;
use openkeri::witness::{self, Promulgation, Witness};
use openkeri_net::{serve, Client, Handler, WitnessHost};
use tokio::net::TcpListener;

/// A witness that answers HTTP on the loopback address.
struct Served {
    pre: String,
    url: String,
}

/// Starts a witness on a port the system picks, and has it sign for its URL.
async fn start(seed: u8, client: Client) -> Result<Served, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://127.0.0.1:{}/", listener.local_addr()?.port());

    // A witness's key cannot rotate, and the key is its identifier.
    let witness = Witness::new(Signer::from_seed(&[seed; 32], false))?;
    let pre = witness.pre().to_string();

    // The host puts the witness behind a server. Its last argument is how many
    // other witnesses it passes each receipt to: none, so the controller's
    // round does all the spreading here.
    let host = WitnessHost::with_fanout(witness, Endpoints::new(), client, 0);
    let handler: Arc<dyn Handler> = Arc::new(host.clone());
    tokio::spawn(serve(listener, handler, None));

    // The witness signs a reply that says where it is. An introduction gives
    // this reply out, and the reader verifies it.
    let heading = Heading {
        sender: &pre,
        dt: &openkeri_net::now(),
        route: "",
    };
    let reply = Endpoints::location_reply(heading, &pre, "http", &url, Format::V1)?;
    host.with(|witness, endpoints| -> openkeri::Result<()> {
        let mut message = Message::new(reply.clone(), vec![]);
        message
            .receipts
            .push((pre.clone(), witness.sign(&reply.raw)?));
        endpoints.process(&message, &witness.log)?;
        Ok(())
    })?;
    Ok(Served { pre, url })
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = Client::new().timeout(Duration::from_secs(5));

    let mut witnesses = Vec::new();
    for seed in [101, 102, 103] {
        witnesses.push(start(seed, client.clone()).await?);
    }
    println!("witnesses served      {}", witnesses.len());

    // The controller: an identifier with those three witnesses and a tally of two.
    let now = Signer::from_seed(&[1; 32], true);
    let next = Signer::from_seed(&[2; 32], true);
    let icp = incept(&Inception {
        witnesses: witnesses.iter().map(|w| w.pre.clone()).collect(),
        witness_threshold: 2,
        ..Inception::single(&now.public_key(), &key_digest(&next.public_key()))
    })?;
    let pre = icp.pre().to_string();
    let signature = now.sign_indexed(&icp.raw, 0);
    let inception = Message::new(icp, vec![signature]);

    let (mut log, mut endpoints) = (Log::new(), Endpoints::new());
    log.own(&pre);

    // An introduction is a URL. The client fetches it, and what comes back is
    // verified before the endpoint records take it.
    for (n, served) in witnesses.iter().enumerate() {
        let oobi = Oobi::parse(&format!("{}oobi/{}/controller", served.url, served.pre))?;
        let found = client.introduce(&oobi, &mut log, &mut endpoints).await?;
        let Introduced::Endpoints(found) = found else {
            return Err("the witness answers with its endpoints".into());
        };
        println!(
            "introduced to {n}       {} endpoint, the URL it was served at: {}",
            found.len(),
            found[0].url == served.url
        );
    }

    // The round of chapter 5, with each visit an HTTP request.
    let mut round = Promulgation::start(&mut log, inception, Source::Local)?;
    let visits = client.promulgate(&mut round, &mut log, &endpoints).await?;
    println!("visits made           {visits}");
    println!("witnessed             {}", round.witnessed());
    let tally = witness::tally(&log, &pre, 0)?.ok_or("the log holds the event")?;
    println!(
        "the controller holds  {} receipts of {}",
        tally.receipts, tally.witnesses
    );

    // A validator asks one witness for the log. It verifies each message as
    // it takes it in, so it does not rely on the witness that sent them.
    let url = &witnesses[1].url;
    let mut validator = Log::new();
    let messages = client.log(url, &pre, None).await?;
    println!("messages in the log   {}", messages.len());
    for message in messages {
        validator.receive(message, Source::Remote)?;
    }
    let tally = witness::tally(&validator, &pre, 0)?.ok_or("the validator holds the event")?;
    println!(
        "the validator holds   {} receipts, threshold {}",
        tally.receipts, tally.threshold
    );

    // A witness also gives every receipt it holds for one event.
    let receipts = client
        .receipts(url, &pre, 0)
        .await?
        .ok_or("the witness holds the event")?;
    println!(
        "receipts for event 0  {}",
        receipts.witness_signatures.len()
    );
    println!(
        "receipts for event 7  {:?}",
        client.receipts(url, &pre, 7).await?.map(|_| ())
    );

    // A log the witness does not hold.
    let stranger = Signer::from_seed(&[9; 32], true).public_key();
    match client.log(url, &stranger, None).await {
        Ok(_) => println!("a stranger's log      held"),
        Err(refused) => println!("a stranger's log      {refused}"),
    }
    Ok(())
}
