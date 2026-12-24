//! Every rule a vLEI is held to, each with a chain that breaks it and nothing else.
//!
//! Each test starts from the chain of `common`, which keeps every rule, changes one thing, and
//! expects exactly that rule to fail. `tests/RULES.md` lists them.

mod common;

use common::*;
use openkeri::keys::{Algorithm, Signer};
use openkeri_vlei::{KeyRules, Kind, MaxAge, Outcome, Policy, Rule};
use serde_json::{json, Value};

fn chain() -> World {
    World::new(&Plan::default())
}

/// The chain with the terms of each credential of one type changed.
fn edited(of: Kind, edit: impl Fn(&mut openkeri::acdc::Terms, &World) + 'static) -> World {
    World::new(&Plan {
        edit: Box::new(move |kind, terms, world| {
            if kind == of {
                edit(terms, world);
            }
        }),
        ..Plan::default()
    })
}

/// The chain with each credential of one type changed after it is made.
fn reshaped(of: Kind, change: impl Fn(&mut openkeri::said::Sad) + 'static) -> World {
    World::new(&Plan {
        reshape: Box::new(move |kind, sad| {
            if kind == of {
                change(sad);
            }
        }),
        ..Plan::default()
    })
}

#[test]
fn a_chain_that_keeps_every_rule_is_valid() {
    let world = chain();
    let policy = world.policy();
    let pre = |name: &str| world.party(name).pre.clone();
    for place in PLACES {
        let verdict = world.judge(place, &policy);
        assert!(verdict.ok, "{place}: {:#}", verdict.to_json());
        assert!(verdict.checks.iter().all(|c| c.outcome == Outcome::Held));
        let facts = verdict.facts.unwrap();
        assert_eq!(facts.lei, if place == "qvi" { QVI_LEI } else { LEI });
        assert_eq!(facts.root, pre("root"));
        assert_eq!(facts.external, pre("geda"));
        assert_eq!(facts.qvi, pre("qvi"));
        let role = match place {
            "oor" | "oor-auth" => Some(OFFICIAL),
            "qvi" | "le" => None,
            _ => Some(ENGAGEMENT),
        };
        assert_eq!(facts.role.as_deref(), role, "{place}");
        let holder = match place {
            "qvi" | "oor-auth" | "ecr-auth" => "qvi",
            "le" => "le",
            _ => "person",
        };
        assert_eq!(facts.holder, pre(holder), "{place}");
        assert!(verdict.revoked.is_empty());
    }
    let kinds = |place| {
        let chain = world.judge(place, &policy).chain;
        chain.iter().map(|link| link.kind).collect::<Vec<_>>()
    };
    assert_eq!(
        kinds("oor"),
        [
            Kind::Qvi,
            Kind::LegalEntity,
            Kind::OorAuthorization,
            Kind::Oor
        ]
    );
    assert_eq!(
        kinds("ecr-direct"),
        [Kind::Qvi, Kind::LegalEntity, Kind::Ecr]
    );
}

/// Every rule is one some valid chain is held to, or one of the caller's.
#[test]
fn every_rule_is_checked() {
    let world = chain();
    let policy = Policy {
        types: Some(Kind::ALL.to_vec()),
        roles: Some(vec![OFFICIAL.into()]),
        leis: Some(vec![LEI.into()]),
        max_age: Some(MaxAge {
            seconds: 60,
            now: DT.into(),
        }),
        ..world.policy()
    };
    let verdict = world.judge_asked(world.credential("oor"), &policy, Some(DT));
    assert!(verdict.ok, "{:#}", verdict.to_json());
    for rule in Rule::ALL {
        assert!(verdict.checks.iter().any(|c| c.rule == *rule), "{rule}");
    }
}

#[test]
fn rule_type_another_schema() {
    let world = reshaped(Kind::Oor, |sad| {
        sad["s"] = json!("EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q");
    });
    world.breaks_only("oor", &world.policy(), Rule::Type);
}

#[test]
fn rule_disclosed_attributes_or_edges_by_digest() {
    for section in ["a", "e"] {
        let world = reshaped(Kind::Oor, move |sad| {
            sad[section] = sad[section]["d"].clone()
        });
        world.breaks_only("oor", &world.policy(), Rule::Disclosed);
    }
}

#[test]
fn rule_schema_an_attribute_it_does_not_have() {
    let world = edited(Kind::Oor, |terms, _| {
        terms.data.insert("nickname".into(), json!("Johnny Doe"));
    });
    let verdict = world.breaks_only("oor", &world.policy(), Rule::Schema);
    let detail = &verdict.first_failure().unwrap().detail;
    assert!(detail.contains("at: a"), "{detail}");
}

/// The schemas give `dt` the format `date-time`, which JSON Schema lets a validator pass over.
#[test]
fn rule_schema_a_date_that_is_none() {
    let world = reshaped(Kind::LegalEntity, |sad| {
        let mut block = sad["a"].as_object().unwrap().clone();
        block["dt"] = json!("last week");
        sad["a"] = Value::Object(openkeri::said::saidify(&block, &["d"]).unwrap());
    });
    world.breaks_only("le", &world.policy(), Rule::Schema);
}

#[test]
fn rule_digests_attributes_without_their_own() {
    let world = reshaped(Kind::LegalEntity, |sad| {
        sad["a"].as_object_mut().unwrap().shift_remove("d");
    });
    world.breaks_only("le", &world.policy(), Rule::Digests);
}

/// The digest in the rules files of GLEIF's issuing scripts, for each type.
#[test]
fn rule_rules_the_digest_of_the_issuing_scripts() {
    for (place, kind) in [
        ("qvi", Kind::Qvi),
        ("le", Kind::LegalEntity),
        ("oor-auth", Kind::OorAuthorization),
        ("oor", Kind::Oor),
        ("ecr-auth", Kind::EcrAuthorization),
        ("ecr", Kind::Ecr),
    ] {
        let world = reshaped(kind, |sad| {
            sad["r"] = json!("EDIai3Wkd-Z_4cezz9nYEcCK3KNH5saLvZoS_84JL6NU");
        });
        let verdict = world.breaks_only(place, &world.policy(), Rule::Rules);
        let detail = &verdict.first_failure().unwrap().detail;
        assert!(detail.contains("GLEIF's issuing scripts"), "{detail}");
    }
}

#[test]
fn rule_rules_none_at_all() {
    let world = reshaped(Kind::Qvi, |sad| {
        sad.shift_remove("r");
    });
    world.breaks_only("qvi", &world.policy(), Rule::Rules);
}

/// Another text also breaks the schema, which holds each text; the rule finds it by itself.
#[test]
fn rule_rules_another_text_or_one_more() {
    let clause = |change: fn(&mut Value)| {
        edited(Kind::LegalEntity, move |terms, _| {
            change(terms.rules.as_mut().unwrap());
        })
    };
    for world in [
        clause(|r| r["usageDisclaimer"]["l"] = json!("Use it as you like.")),
        clause(|r| r["warranty"] = json!({ "l": "It is guaranteed." })),
    ] {
        let verdict = world.judge("le", &world.policy());
        assert!(verdict.failed().contains(&Rule::Rules));
    }
}

/// The published rules by their digest: a compact section says the same.
#[test]
fn the_rules_by_their_true_digest_are_accepted() {
    for kind in Kind::ALL {
        let world = reshaped(kind, |sad| sad["r"] = sad["r"]["d"].clone());
        for place in PLACES {
            let verdict = world.judge(place, &world.policy());
            assert!(verdict.ok, "{kind}, {place}: {:#}", verdict.to_json());
        }
    }
}

#[test]
fn rule_chain_a_credential_withheld() {
    let mut world = chain();
    world.withhold("oor-auth");
    world.breaks_only("oor", &world.policy(), Rule::Chain);
}

/// The edge states the schema it must, and names a credential of another type.
#[test]
fn rule_chain_a_credential_of_another_type() {
    let world = edited(Kind::Oor, |terms, world| {
        terms.edges.as_mut().unwrap()["auth"]["n"] = json!(world.credential("le").said());
    });
    world.breaks_only("oor", &world.policy(), Rule::Chain);
}

#[test]
fn rule_external_issuer_one_the_policy_does_not_name() {
    let world = chain();
    let mut policy = world.policy();
    policy.roots[0].external = vec![world.party("other-geda").pre.clone()];
    for place in PLACES {
        world.breaks_only(place, &policy, Rule::ExternalIssuer);
    }
    policy.roots.clear();
    world.breaks_only("oor", &policy, Rule::ExternalIssuer);
}

#[test]
fn rule_root_delegation_another_root() {
    let world = chain();
    let mut policy = world.policy();
    policy.roots[0].root = world.party("other-geda").pre.clone();
    world.breaks_only("oor", &policy, Rule::RootDelegation);
}

#[test]
fn rule_qvi_delegation_none_or_by_another() {
    for delegator in [None, Some("root")] {
        let mut plan = Plan::default();
        plan.qvi.delegator = delegator;
        let world = World::new(&plan);
        world.breaks_only("oor", &world.policy(), Rule::QviDelegation);
    }
}

#[test]
fn rule_issuer_another_qvi() {
    let world = edited(Kind::Oor, |terms, world| {
        terms.issuer = world.party("other-qvi").pre.clone();
        terms.registry = Some(world.party("other-qvi").registry.clone());
    });
    world.breaks_only("oor", &world.policy(), Rule::Issuer);
}

/// The legal entity authorizes another QVI than its own, which then issues the role. Each edge
/// holds by itself.
#[test]
fn rule_authorization_recipient_another_qvi() {
    let world = World::new(&Plan {
        edit: Box::new(|kind, terms, world| {
            let other = world.party("other-qvi");
            match kind {
                Kind::OorAuthorization => terms.recipient = Some(other.pre.clone()),
                Kind::Oor => {
                    terms.issuer = other.pre.clone();
                    terms.registry = Some(other.registry.clone());
                }
                _ => {}
            }
        }),
        ..Plan::default()
    });
    for place in ["oor-auth", "oor"] {
        world.breaks_only(place, &world.policy(), Rule::AuthorizationRecipient);
    }
}

#[test]
fn rule_lei_check_digits_that_do_not_hold() {
    let world = World::new(&Plan {
        edit: Box::new(|kind, terms, _| {
            if kind != Kind::Qvi {
                terms.data["LEI"] = json!("875500ELOZEL05BVXV38");
            }
        }),
        ..Plan::default()
    });
    for place in ["le", "oor", "ecr", "ecr-direct"] {
        world.breaks_only(place, &world.policy(), Rule::Lei);
    }
}

#[test]
fn rule_lei_chain_another_legal_entitys() {
    for (kind, place) in [
        (Kind::OorAuthorization, "oor-auth"),
        (Kind::Oor, "oor"),
        (Kind::EcrAuthorization, "ecr-auth"),
        (Kind::Ecr, "ecr"),
        (Kind::Ecr, "ecr-direct"),
    ] {
        let world = edited(kind, |terms, _| terms.data["LEI"] = json!(OTHER_LEI));
        world.breaks_only(place, &world.policy(), Rule::LeiChain);
    }
}

#[test]
fn rule_grace_period_shorter_than_90_days() {
    let with = |days: u64| {
        edited(Kind::Qvi, move |terms, _| {
            terms.data.insert("gracePeriod".into(), json!(days));
        })
    };
    let world = with(89);
    world.breaks_only("le", &world.policy(), Rule::GracePeriod);
    let world = with(90);
    assert!(world.judge("le", &world.policy()).ok);
}

#[test]
fn rule_holder_an_identifier_that_cannot_rotate() {
    let world = edited(Kind::LegalEntity, |terms, _| {
        let fixed = Signer::from_seed(&[99; 32], false).public_key();
        terms.recipient = Some(fixed);
    });
    world.breaks_only("le", &world.policy(), Rule::Holder);

    let mut world = chain();
    world.abandon("person");
    world.breaks_only("oor", &world.policy(), Rule::Holder);

    let world = edited(Kind::LegalEntity, |terms, _| {
        terms.recipient = Some("the legal entity".into());
    });
    world.breaks_only("le", &world.policy(), Rule::Holder);
}

#[test]
fn rule_named_a_blank_name_or_role() {
    for (field, blank) in [("officialRole", " "), ("personLegalName", "")] {
        let world = World::new(&Plan {
            edit: Box::new(move |kind, terms, _| {
                if matches!(kind, Kind::OorAuthorization | Kind::Oor) {
                    terms.data[field] = json!(blank);
                }
            }),
            ..Plan::default()
        });
        world.breaks_only("oor", &world.policy(), Rule::Named);
    }
}

#[test]
fn rule_authorized_holder_another_person() {
    for (kind, place) in [(Kind::Oor, "oor"), (Kind::Ecr, "ecr")] {
        let world = edited(kind, |terms, world| {
            terms.recipient = Some(world.party("other-person").pre.clone());
        });
        world.breaks_only(place, &world.policy(), Rule::AuthorizedHolder);
    }
}

#[test]
fn rule_authorized_name_another() {
    for (kind, place) in [(Kind::Oor, "oor"), (Kind::Ecr, "ecr")] {
        let world = edited(kind, |terms, _| {
            terms.data["personLegalName"] = json!("Jane Doe");
        });
        let verdict = world.breaks_only(place, &world.policy(), Rule::AuthorizedName);
        // The verdict's JSON is made to be stored and shown: it names no person.
        let text = verdict.to_json().to_string();
        assert!(!text.contains("Doe"), "{text}");
    }
}

#[test]
fn rule_authorized_role_another() {
    for (kind, place, field) in [
        (Kind::Oor, "oor", "officialRole"),
        (Kind::Ecr, "ecr", "engagementContextRole"),
    ] {
        let world = edited(kind, move |terms, _| {
            terms.data[field] = json!("Chair of the Board");
        });
        world.breaks_only(place, &world.policy(), Rule::AuthorizedRole);
    }
}

#[test]
fn rule_not_revoked_anywhere_in_the_chain() {
    for revoked in ["qvi", "le", "oor-auth", "oor"] {
        let mut world = chain();
        world.revoke(revoked);
        let verdict = world.breaks_only("oor", &world.policy(), Rule::NotRevoked);
        let [found] = &verdict.revoked[..] else {
            panic!("one revocation: {:?}", verdict.revoked);
        };
        assert_eq!(found.credential, world.credential(revoked).said());
        assert_eq!(found.dated.as_deref(), Some(REVOKED));
        assert_eq!(
            verdict.first_failure().unwrap().credential,
            found.credential
        );
    }
    // A revocation beside the chain leaves it valid.
    let mut world = chain();
    world.revoke("ecr-auth");
    assert!(world.judge("oor", &world.policy()).ok);
}

/// What openkeri refuses and no rule before it names: a credential no registry shows as issued.
#[test]
fn rule_verifies_no_registry_shows_it() {
    let mut world = chain();
    world.registries = openkeri::tel::Registries::new();
    let verdict = world.breaks_only("oor", &world.policy(), Rule::Verifies);
    assert_eq!(
        verdict.first_failure().unwrap().credential,
        world.credential("qvi").said()
    );
}

#[test]
fn rule_accepted_type() {
    let world = chain();
    let policy = Policy {
        types: Some(vec![Kind::Oor]),
        ..world.policy()
    };
    assert!(world.judge("oor", &policy).ok);
    world.breaks_only("ecr", &policy, Rule::AcceptedType);
}

#[test]
fn rule_accepted_role() {
    let world = chain();
    let policy = Policy {
        roles: Some(vec![OFFICIAL.into()]),
        ..world.policy()
    };
    assert!(world.judge("oor", &policy).ok);
    world.breaks_only("ecr", &policy, Rule::AcceptedRole);
    // A credential that states no role.
    world.breaks_only("le", &policy, Rule::AcceptedRole);
}

#[test]
fn rule_accepted_lei() {
    let world = chain();
    let policy = |lei: &str| Policy {
        leis: Some(vec![lei.into()]),
        ..world.policy()
    };
    assert!(world.judge("oor", &policy(LEI)).ok);
    world.breaks_only("oor", &policy(OTHER_LEI), Rule::AcceptedLei);
}

#[test]
fn rule_state_age_too_old_unknown_or_in_the_future() {
    let world = chain();
    let at = |now: &str| Policy {
        max_age: Some(MaxAge {
            seconds: 3600,
            now: now.into(),
        }),
        ..world.policy()
    };
    let oor = world.credential("oor");
    let asked = |now: &str, asked: Option<&str>| world.judge_asked(oor, &at(now), asked);
    let limit = "2026-12-24T11:00:00.000000+00:00";
    assert!(asked(limit, Some(DT)).ok);
    for verdict in [
        asked("2026-12-24T11:00:00.000001+00:00", Some(DT)),
        asked(DT, Some(limit)),
        asked(limit, None),
        asked("today", Some(DT)),
    ] {
        assert_breaks_only(&verdict, Rule::StateAge);
    }
}

/// Each rule on keys: broken, it refuses the chain; where the policy asks for a report, the
/// chain stays valid and the verdict names the rule.
#[track_caller]
fn key_rule(rule: Rule, place: &str, change: impl Fn(&mut Plan)) {
    let mut plan = Plan::default();
    change(&mut plan);
    let world = World::new(&plan);
    world.breaks_only(place, &world.policy(), rule);
    let told = Policy {
        key_rules: KeyRules::Reported,
        ..world.policy()
    };
    let verdict = world.judge(place, &told);
    assert!(verdict.ok, "{:#}", verdict.to_json());
    assert_eq!(verdict.reported(), [rule]);
}

#[test]
fn rule_gleif_keys_one_key_or_one_that_signs_alone() {
    key_rule(Rule::GleifKeys, "oor", |plan| {
        (plan.geda.count, plan.geda.threshold) = (1, 1);
    });
    key_rule(Rule::GleifKeys, "oor", |plan| plan.geda.threshold = 1);
    key_rule(Rule::GleifKeys, "oor", |plan| plan.root.threshold = 1);
}

#[test]
fn rule_gleif_witnesses_too_few_or_a_low_threshold() {
    key_rule(Rule::GleifWitnesses, "oor", |plan| {
        (plan.geda.witnesses, plan.geda.witness_threshold) = (4, 4);
    });
    key_rule(Rule::GleifWitnesses, "oor", |plan| {
        plan.root.witness_threshold = 3;
    });
}

#[test]
fn rule_qvi_keys_too_few_or_one_that_signs_alone() {
    key_rule(Rule::QviKeys, "oor", |plan| plan.qvi.count = 2);
    key_rule(Rule::QviKeys, "oor", |plan| plan.qvi.threshold = 1);
    // The holder of the QVI credential, where that is what is asked about.
    key_rule(Rule::QviKeys, "qvi", |plan| plan.qvi.count = 2);
}

#[test]
fn rule_qvi_witnesses_too_few_or_a_low_threshold() {
    key_rule(Rule::QviWitnesses, "oor", |plan| {
        (plan.qvi.witnesses, plan.qvi.witness_threshold) = (4, 4);
    });
    key_rule(Rule::QviWitnesses, "oor", |plan| {
        plan.qvi.witness_threshold = 3;
    });
}

#[test]
fn rule_qvi_delegates_without_do_not_delegate() {
    key_rule(Rule::QviDelegates, "oor", |plan| plan.qvi.config.clear());
}

#[test]
fn rule_le_keys_several_and_one_signs_alone() {
    key_rule(Rule::LegalEntityKeys, "oor", |plan| plan.le.threshold = 1);
    key_rule(Rule::LegalEntityKeys, "le", |plan| plan.le.threshold = 1);
    // One authorized representative is allowed, and so is one key.
    let mut plan = Plan::default();
    (plan.le.count, plan.le.threshold) = (1, 1);
    let world = World::new(&plan);
    assert!(world.judge("oor", &world.policy()).ok);
}

#[test]
fn rule_signing_keys_of_another_algorithm() {
    key_rule(Rule::SigningKeys, "oor", |plan| {
        plan.le.algorithm = Algorithm::Secp256k1;
    });
}

/// What the verdict does not vouch for is said.
#[test]
fn what_is_not_checked_is_named() {
    let world = chain();
    let says = |place: &str, policy: &Policy, words: &str| {
        let verdict = world.judge(place, policy);
        verdict.unchecked.iter().any(|line| line.contains(words))
    };
    let policy = world.policy();
    for place in PLACES {
        assert!(says(place, &policy, "controls its holder's identifier"));
        assert!(says(place, &policy, "register of LEIs was not asked"));
        assert!(says(place, &policy, "the policy sets no limit"));
    }
    assert!(says("ecr-direct", &policy, "issued an authorization"));
    assert!(!says("ecr", &policy, "issued an authorization"));
    let told = Policy {
        key_rules: KeyRules::Reported,
        ..world.policy()
    };
    assert!(says("oor", &told, "keep their keys does not count"));
}
