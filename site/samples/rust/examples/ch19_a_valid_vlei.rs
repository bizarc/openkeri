// Chapter 19: a chain of vLEI credentials, judged under a verifier's policy.
use openkeri_vlei::{Kind, MaxAge, Policy, Root, Verdict};

// The chain is the one the tests of `openkeri-vlei` make, in memory: a root,
// the external identifier it delegates, a QVI, a legal entity and a person,
// with the credentials between them. It keeps every rule.
#[path = "../../../../openkeri-vlei/tests/common/mod.rs"]
mod chain;
use chain::{Plan, World, DT};

/// One line for a verdict: valid with what it says, or the rule that failed first.
fn line(verdict: &Verdict) -> String {
    match (&verdict.facts, verdict.first_failure()) {
        (Some(facts), _) => format!(
            "valid: {} for the LEI {}, role {:?}",
            facts.kind.name(),
            facts.lei,
            facts.role.as_deref().unwrap_or("none")
        ),
        (None, Some(failed)) => format!("refused by `{}`: {}", failed.rule.id(), failed.detail),
        (None, None) => "refused".to_string(),
    }
}

fn main() {
    let mut world = World::new(&Plan::default());
    let pre = |name: &str| world.party(name).pre.clone();

    // The verifier names the root it trusts, and the external identifier
    // under it that may issue a QVI's credential. No log says which these are.
    let roots = vec![Root {
        root: pre("root"),
        external: vec![pre("geda")],
    }];
    let policy = Policy::new(roots.clone());

    // The credential of a person's official role, and every credential above it.
    let verdict = world.judge("oor", &policy);
    println!("the role credential   {}", line(&verdict));
    let kinds: Vec<&str> = verdict.chain.iter().map(|link| link.kind.name()).collect();
    println!("its chain             {}", kinds.join(" > "));
    println!("rules checked         {}", verdict.checks.len());
    println!("not checked           {} things:", verdict.unchecked.len());
    for line in &verdict.unchecked {
        println!("  - {line}");
    }

    // The same credential under policies that ask for more.
    let chief = Policy {
        types: Some(vec![Kind::Oor]),
        roles: Some(vec!["Chief Executive Officer".into()]),
        ..Policy::new(roots.clone())
    };
    println!(
        "a chief executive?    {}",
        line(&world.judge("oor", &chief))
    );
    let finance = Policy {
        roles: Some(vec!["Chief Financial Officer".into()]),
        ..Policy::new(roots.clone())
    };
    println!(
        "a finance chief?      {}",
        line(&world.judge("oor", &finance))
    );

    // A verifier that names another root. The chain is the same.
    let other = Policy::new(vec![Root {
        root: pre("geda"),
        external: vec![pre("qvi")],
    }]);
    println!(
        "under another root    {}",
        line(&world.judge("oor", &other))
    );

    // How old the word on revocation may be. The verifier says when it last
    // asked each registry, and what the time is now: the crate reads no clock.
    let fresh = Policy {
        max_age: Some(MaxAge {
            seconds: 3600,
            now: "2026-12-24T10:30:00.000000+00:00".into(),
        }),
        ..Policy::new(roots.clone())
    };
    let asked = world.judge_asked(world.credential("oor"), &fresh, Some(DT));
    println!("asked 30 minutes ago  {}", line(&asked));
    println!(
        "its state is as of    {}",
        asked.state_as_of.as_deref().unwrap_or("unknown")
    );
    let never = world.judge("oor", &fresh);
    println!("asked, time unknown   {}", line(&never));

    // The legal entity's credential is revoked. The role credential under it
    // is still issued, and is no longer a valid vLEI.
    world.revoke("le");
    let verdict = world.judge("oor", &policy);
    println!("after a revocation    {}", line(&verdict));
    println!("revoked in the chain  {}", verdict.revoked.len());
    println!(
        "the QVI's credential  {}",
        line(&world.judge("qvi", &policy))
    );
}
