"""Current E09 studies and offline replay of retired R09 sampling."""

LEGACY_ACTIONS = ('collect', 'verify', 'plot')
RETIRED = ('E09 standalone continuous-ledger TPS sampling is retired. '
           'Run functional coverage with --profile quick --study E09-APP-FIT; '
           'use timing E09 --study E09-APP-FIT or E09-PGO-HOLDOUT for the two studies. '
           'Existing paper batches may only be collected, verified or plotted with --batch-id.')


def legacy_replay(args):
    return (args.target == 'E09' and args.profile == 'paper'
            and args.action in LEGACY_ACTIONS and bool(args.batch_id)
            and not args.run_id and not args.dry_run)


def validate_request(args):
    if args.profile != 'paper':
        return
    includes_e09 = args.target == 'E09' or (args.target == 'all'
        and (not args.until or args.until >= 'E09')
        and (not args.case or args.case.startswith('E09-')))
    if includes_e09 and not legacy_replay(args):
        raise ValueError(RETIRED)
