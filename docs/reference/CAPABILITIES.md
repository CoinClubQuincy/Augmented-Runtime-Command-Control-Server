# Generated capability inventory

Generated from `arc_cli/registry.json`; do not edit manually. Registry classification is not independent runtime verification.

Schema: `arc.registry/v3`
Registry Git blob: `4cdc23c618e2dd38df9906e962eba7d775f044c7`

Commands: **706** (50 experimental, 612 operational, 44 planned).

| Command ID | Command | Domain | Effect | Maturity |
| --- | --- | --- | --- | --- |
| actor.list | actor list | governance | observe | operational |
| actor.register | actor register | governance | mutate | operational |
| actor.revoke | actor revoke | governance | mutate | operational |
| alarm.history | alarm history | observability | observe | operational |
| alarm.list | alarm list | observability | observe | operational |
| alarm.show | alarm show | observability | observe | operational |
| animation.sample | animation sample | junior | mutate | operational |
| approval.approve | approval approve | governance | mutate | operational |
| approval.list | approval list | governance | observe | operational |
| approval.reject | approval reject | governance | mutate | operational |
| approval.request | approval request | governance | record | operational |
| approval.show | approval show | governance | observe | operational |
| artifact.define | artifact define | library | record | operational |
| artifact.history | artifact history | library | observe | operational |
| artifact.search | artifact search | library | observe | operational |
| artifact.show | artifact show | library | observe | operational |
| assertion.contradict | assertion contradict | library | record | operational |
| assertion.corroborate | assertion corroborate | library | record | operational |
| assertion.expire | assertion expire | library | record | operational |
| assertion.investigate | assertion investigate | library | record | operational |
| assertion.observe | assertion observe | library | record | operational |
| assertion.show | assertion show | library | observe | operational |
| assertion.supersede | assertion supersede | library | record | operational |
| audit.close | audit close | work | mutate | operational |
| audit.link | audit link | work | mutate | operational |
| audit.list | audit list | work | observe | operational |
| audit.note | audit note | work | record | operational |
| audit.open | audit open | work | record | operational |
| audit.run | audit run | audit | record | operational |
| authority.grant | authority grant | governance | mutate | operational |
| authority.list | authority list | governance | observe | operational |
| authority.revoke | authority revoke | governance | mutate | operational |
| aws.apigateway.apis | aws apigateway apis | cloud | observe | operational |
| aws.apigatewayv2.apis | aws apigatewayv2 apis | cloud | observe | operational |
| aws.cloudformation.stacks | aws cloudformation stacks | cloud | observe | operational |
| aws.cloudfront.distributions | aws cloudfront distributions | cloud | observe | operational |
| aws.cloudwatch.alarms | aws cloudwatch alarms | cloud | observe | operational |
| aws.codebuild.projects | aws codebuild projects | cloud | observe | operational |
| aws.codepipeline.pipelines | aws codepipeline pipelines | cloud | observe | operational |
| aws.cognito.pools | aws cognito pools | cloud | observe | operational |
| aws.dynamodb.tables | aws dynamodb tables | cloud | observe | operational |
| aws.ecr.repositories | aws ecr repositories | cloud | observe | operational |
| aws.ecs.clusters | aws ecs clusters | cloud | observe | operational |
| aws.eventbridge.buses | aws eventbridge buses | cloud | observe | operational |
| aws.graph | aws graph | cloud | observe | operational |
| aws.health.events | aws health events | cloud | observe | operational |
| aws.iam.roles | aws iam roles | cloud | observe | operational |
| aws.identity | aws identity | cloud | observe | operational |
| aws.inventory | aws inventory | cloud | observe | operational |
| aws.lambda.functions | aws lambda functions | cloud | observe | operational |
| aws.logs.groups | aws logs groups | cloud | observe | operational |
| aws.network.security-groups | aws network security-groups | cloud | observe | operational |
| aws.network.subnets | aws network subnets | cloud | observe | operational |
| aws.network.vpcs | aws network vpcs | cloud | observe | operational |
| aws.opensearch.domains | aws opensearch domains | cloud | observe | operational |
| aws.route53.zones | aws route53 zones | cloud | observe | operational |
| aws.s3.buckets | aws s3 buckets | cloud | observe | operational |
| aws.secrets.metadata | aws secrets metadata | cloud | observe | operational |
| aws.sqs.queues | aws sqs queues | cloud | observe | operational |
| aws.stepfunctions.state-machines | aws stepfunctions state-machines | cloud | observe | operational |
| aws.waf.web-acls | aws waf web-acls | cloud | observe | operational |
| backup.prune | backup prune | continuity | destructive | planned |
| backup.restore | backup restore | continuity | consequential | planned |
| backup.run | backup run | continuity | consequential | operational |
| backup.snapshots | backup snapshots | continuity | observe | operational |
| backup.status | backup status | continuity | observe | operational |
| backup.verify | backup verify | continuity | observe | planned |
| browser.accessibility | browser accessibility | browser | observe | operational |
| browser.artifacts | browser artifacts | browser | observe | operational |
| browser.audit | browser audit | browser | observe | operational |
| browser.console | browser console | browser | observe | operational |
| browser.content | browser content | browser | observe | operational |
| browser.devices | browser devices | browser | observe | operational |
| browser.emulate | browser emulate | browser | observe | operational |
| browser.extract | browser extract | browser | observe | operational |
| browser.inspect | browser inspect | browser | observe | operational |
| browser.links | browser links | browser | observe | operational |
| browser.metadata | browser metadata | browser | observe | operational |
| browser.metrics | browser metrics | browser | observe | operational |
| browser.network | browser network | browser | observe | operational |
| browser.pdf | browser pdf | browser | record | operational |
| browser.performance | browser performance | browser | observe | operational |
| browser.screenshot | browser screenshot | browser | record | operational |
| browser.selector-test | browser selector-test | browser | observe | operational |
| browser.session | browser session | browser | observe | operational |
| browser.smoke | browser smoke | browser | record | operational |
| browser.snapshot | browser snapshot | browser | record | operational |
| browser.status | browser status | browser | observe | operational |
| browser.test | browser test | browser | observe | operational |
| browser.view | browser view | browser | observe | operational |
| browser.watch | browser watch | browser | record | operational |
| canopy.status | canopy status | observability | observe | operational |
| capability.define | capability define | library | record | operational |
| capability.history | capability history | library | observe | operational |
| capability.maturity | capability maturity | library | observe | operational |
| capability.resilience | capability resilience | library | observe | operational |
| capability.search | capability search | library | observe | operational |
| capability.show | capability show | library | observe | operational |
| capstone.advance | capstone advance | capstone | mutate | operational |
| capstone.gate | capstone gate | capstone | consequential | operational |
| capstone.next | capstone next | capstone | observe | operational |
| capstone.status | capstone status | capstone | observe | operational |
| captain.brief | captain brief | governance | observe | operational |
| captain.events | captain events | governance | observe | operational |
| captain.log | captain log | governance | record | operational |
| change.preview | change preview | governance | observe | operational |
| channel.status | channel status | messaging | observe | operational |
| ci.local | ci local | ci | record | operational |
| command.examples | command examples | command | observe | operational |
| command.explain | command explain | command | observe | operational |
| command.list | command list | governance | observe | operational |
| command.search | command search | governance | observe | operational |
| command.show | command show | governance | observe | operational |
| command.validate | command validate | governance | observe | operational |
| company.audit | company audit | company | observe | operational |
| company.automation | company automation | company | observe | operational |
| company.decision-template | company decision-template | company | observe | operational |
| company.doctrine | company doctrine | company | observe | operational |
| company.growth | company growth | company | observe | operational |
| company.lifecycles | company lifecycles | company | observe | operational |
| company.objects | company objects | company | observe | operational |
| company.projections | company projections | company | observe | operational |
| completion.generate | completion generate | command | observe | operational |
| container.exec | container exec | container | consequential | planned |
| container.list | container list | container | observe | operational |
| container.logs | container logs | container | observe | operational |
| container.restart | container restart | container | consequential | experimental |
| container.show | container show | container | observe | operational |
| container.start | container start | container | consequential | experimental |
| container.stop | container stop | container | consequential | experimental |
| context.show | context | governance | observe | operational |
| corpus.ingest | corpus ingest | junior | mutate | experimental |
| corpus.preflight | corpus preflight | junior | record | operational |
| corpus.search | corpus search | junior | observe | operational |
| corpus.status | corpus status | junior | observe | operational |
| cost.breakdown | cost breakdown | observability | observe | operational |
| cost.status | cost status | product | observe | operational |
| coverage.status | coverage status | governance | observe | operational |
| data.aws | data aws | product | observe | operational |
| data.ga4 | data ga4 | product | observe | operational |
| data.gsc | data gsc | product | observe | operational |
| database.backup | database backup | database | consequential | planned |
| database.list | database list | database | observe | operational |
| database.query | database query | database | observe | operational |
| database.restore | database restore | database | destructive | planned |
| database.status | database status | database | observe | operational |
| decision.compare | decision compare | library | observe | operational |
| decision.explain | decision explain | library | observe | operational |
| decision.optionality | decision optionality | library | observe | operational |
| decision.record | decision record | library | record | operational |
| decision.replay | decision replay | library | observe | operational |
| deck.sample | deck sample | junior | mutate | operational |
| design.catalog | design catalog | junior | observe | operational |
| design.pipeline-verify | design pipeline-verify | junior | mutate | operational |
| design.plan-post | design plan-post | junior | observe | operational |
| design.plan-sample-deck | design plan-sample-deck | junior | observe | operational |
| design.render-brief | design render-brief | junior | mutate | operational |
| design.render-deck | design render-deck | junior | mutate | operational |
| design.render-themed-brief | design render-themed-brief | junior | mutate | operational |
| design.sample-cartoon | design sample-cartoon | junior | mutate | operational |
| design.sample-deck | design sample-deck | junior | mutate | operational |
| design.sample-post | design sample-post | junior | mutate | operational |
| design.themes | design themes | junior | observe | operational |
| digest.daily | digest daily | governance | observe | operational |
| digest.weekly | digest weekly | governance | observe | operational |
| dlq.depth | dlq depth | storage | observe | operational |
| dlq.list | dlq list | storage | observe | operational |
| dlq.redrive | dlq redrive | storage | consequential | operational |
| docker.network.create | docker-network create | network | mutate | experimental |
| docker.network.list | docker-network list | network | observe | operational |
| docker.network.remove | docker-network remove | network | destructive | experimental |
| docker.network.show | docker-network show | network | observe | operational |
| dojo.grade | dojo grade | junior | record | operational |
| dojo.orchestrator_test | dojo orchestrator-test | junior | record | operational |
| dojo.report | dojo report | junior | observe | operational |
| dojo.run | dojo run | junior | mutate | operational |
| dojo.trend | dojo trend | junior | observe | operational |
| edge.routes | edge routes | edge | observe | operational |
| edge.status | edge status | edge | observe | operational |
| edge.tls | edge tls | edge | observe | operational |
| endpoint.list | endpoint list | network | observe | operational |
| endpoint.probe | endpoint probe | network | observe | operational |
| environment.define | environment define | library | record | operational |
| environment.history | environment history | library | observe | operational |
| environment.search | environment search | library | observe | operational |
| environment.show | environment show | library | observe | operational |
| etl.list | etl list | corpus | observe | operational |
| expansion.list | expansion list | product | observe | operational |
| expansion.next | expansion next | product | observe | operational |
| expansion.seed | expansion seed | product | record | operational |
| expansion.status | expansion status | product | observe | operational |
| expansion.update | expansion update | product | mutate | operational |
| experience.run | experience run | product | observe | operational |
| factory.agent.drain | agent drain | governance | mutate | operational |
| factory.agent.heartbeat | agent heartbeat | governance | record | operational |
| factory.agent.list | agent list | governance | observe | operational |
| factory.agent.register | agent register | governance | record | operational |
| factory.agent.revoke | agent revoke | governance | mutate | operational |
| factory.audit.full | audit full | governance | observe | operational |
| factory.briefing | briefing | governance | observe | operational |
| factory.broker.capability-grant | broker capability-grant | governance | record | operational |
| factory.broker.capability-revoke | broker capability-revoke | governance | record | operational |
| factory.broker.handoff-accept | broker handoff-accept | governance | record | operational |
| factory.broker.handoff-create | broker handoff-create | governance | record | operational |
| factory.broker.job-assign | broker job-assign | governance | mutate | operational |
| factory.broker.job-claim | broker job-claim | governance | record | operational |
| factory.broker.job-create | broker job-create | governance | record | operational |
| factory.broker.job-rollback | broker job-rollback | governance | mutate | operational |
| factory.broker.job-start | broker job-start | governance | record | operational |
| factory.broker.job-status | broker job-status | governance | observe | operational |
| factory.broker.job-verify | broker job-verify | governance | record | operational |
| factory.command.score | command score | governance | observe | operational |
| factory.context.packet | context packet | governance | observe | operational |
| factory.data.status | data status | observability | observe | operational |
| factory.eval | eval | governance | observe | operational |
| factory.evidence | evidence | governance | observe | operational |
| factory.guide | guide | governance | observe | operational |
| factory.halt | halt | governance | consequential | operational |
| factory.impact | impact | governance | observe | operational |
| factory.ledger.reconcile | ledger reconcile | governance | consequential | operational |
| factory.next | next | governance | observe | operational |
| factory.orchestration.status | orchestration status | governance | observe | operational |
| factory.overview | overview | governance | observe | operational |
| factory.palette | palette | governance | observe | operational |
| factory.plan.compile | plan compile | governance | record | operational |
| factory.plan.view | plan view | governance | observe | operational |
| factory.policy.agent-event | policy agent-event | governance | record | operational |
| factory.policy.freeze | policy freeze | governance | consequential | operational |
| factory.policy.ownership-set | policy ownership-set | governance | record | operational |
| factory.policy.ownership-show | policy ownership-show | governance | observe | operational |
| factory.policy.status | policy status | governance | observe | operational |
| factory.replay | replay | governance | observe | operational |
| factory.schedule | schedule recommend | governance | observe | operational |
| factory.search | search | knowledge | observe | operational |
| factory.self.audit | self audit | governance | observe | operational |
| factory.share | share | governance | record | operational |
| factory.simulate | simulate | governance | observe | operational |
| factory.tour | tour | governance | observe | operational |
| factory.trace | trace | governance | observe | operational |
| factory.why | why | governance | observe | operational |
| factory.work.offer | work offer | governance | record | operational |
| factory.work.take | work take | governance | mutate | operational |
| feedback.run | feedback run | governance | mutate | experimental |
| file.hash | file hash | filesystem | observe | operational |
| file.list | file list | filesystem | observe | operational |
| file.remove | file remove | system | destructive | planned |
| file.search | file search | filesystem | observe | operational |
| file.show | file show | filesystem | observe | operational |
| file.write | file write | system | mutate | planned |
| finding.close | finding close | work | mutate | operational |
| finding.create | finding create | work | record | operational |
| finding.list | finding list | work | observe | operational |
| finding.receipts | finding receipts | work | observe | operational |
| fleet.beacon | fleet beacon | fleet | observe | operational |
| fleet.enroll | fleet enroll | device | mutate | experimental |
| fleet.list | fleet list | device | observe | operational |
| fleet.publish | fleet publish | device | consequential | operational |
| fleet.retire | fleet retire | device | destructive | experimental |
| fleet.task | fleet task | device | consequential | experimental |
| fleet.verify | fleet verify | device | observe | operational |
| forge.acquire.v3 | forge acquire | forge | record | operational |
| forge.adapter.v3 | forge adapter | forge | record | operational |
| forge.build | forge build | product | observe | experimental |
| forge.doctor | forge doctor | product | observe | operational |
| forge.env | forge env | product | observe | operational |
| forge.promote.v3 | forge promote | forge | consequential | operational |
| forge.publish | forge publish | product | consequential | experimental |
| forge.qualify.v3 | forge qualify | forge | record | operational |
| forge.stage | forge stage | product | consequential | experimental |
| forge.test | forge test | product | observe | operational |
| governor.history | governor history | junior | observe | operational |
| governor.run | governor run | junior | consequential | planned |
| group.list | group list | identity | observe | operational |
| group.show | group show | identity | observe | operational |
| growth.status | growth status | product | observe | operational |
| hardware.pci | hardware pci | system | observe | operational |
| hardware.usb | hardware usb | system | observe | operational |
| helm.list | helm list | compute | observe | operational |
| history.show | history show | governance | observe | operational |
| identity.session.issue | identity session issue | governance | record | operational |
| identity.session.revoke | identity session revoke | governance | mutate | operational |
| identity.show | identity show | governance | observe | operational |
| image.history | image history | compute | observe | operational |
| image.list | image list | compute | observe | operational |
| image.pull | image pull | compute | consequential | experimental |
| image.remove | image remove | compute | destructive | experimental |
| image.sample-post | image sample-post | junior | mutate | operational |
| image.show | image show | compute | observe | operational |
| implementation.define | implementation define | library | record | operational |
| implementation.history | implementation history | library | observe | operational |
| implementation.search | implementation search | library | observe | operational |
| implementation.show | implementation show | library | observe | operational |
| incident.close | incident close | operations | mutate | operational |
| incident.list | incident list | operations | observe | operational |
| incident.mitigate | incident mitigate | operations | record | operational |
| incident.note | incident note | operations | record | operational |
| incident.open | incident open | operations | record | operational |
| incident.status | incident status | operations | observe | operational |
| intel.status | intel status | observability | observe | operational |
| intent.execute | do | governance | observe | operational |
| intent.plan | intent plan | governance | observe | operational |
| intent.submit | intent submit | junior | record | operational |
| interface.define | interface define | library | record | operational |
| interface.history | interface history | library | observe | operational |
| interface.search | interface search | library | observe | operational |
| interface.show | interface show | library | observe | operational |
| internet.api | internet api | internet | observe | operational |
| internet.archive | internet archive | internet | observe | operational |
| internet.audit | internet audit | internet | observe | operational |
| internet.dns | internet dns | internet | observe | operational |
| internet.document | internet document | internet | observe | operational |
| internet.feed | internet feed | internet | observe | operational |
| internet.fetch | internet fetch | internet | observe | operational |
| internet.git | internet git | internet | observe | operational |
| internet.head | internet head | internet | observe | operational |
| internet.links | internet links | internet | observe | operational |
| internet.research | internet research | internet | observe | operational |
| internet.robots | internet robots | internet | observe | operational |
| internet.search | internet search | internet | observe | operational |
| internet.sitemap | internet sitemap | internet | observe | operational |
| job.list | job list | junior | observe | operational |
| job.resolve | job resolve | junior | mutate | operational |
| job.run | job run | junior | consequential | experimental |
| job.show | job show | junior | observe | operational |
| junior.ask | junior ask | junior | observe | operational |
| junior.ask_as | junior ask-as | junior | observe | operational |
| junior.board | junior board | junior | observe | operational |
| junior.chat | junior chat | junior | observe | operational |
| junior.deck | junior deck | junior | observe | operational |
| junior.dojo.cycle | junior dojo-cycle | junior | mutate | operational |
| junior.dojo.install | junior dojo-install | junior | consequential | experimental |
| junior.focus | junior focus | junior | observe | operational |
| junior.gate.browser-server | junior gate browser-server | junior | mutate | operational |
| junior.gate.company-runtime | junior gate company-runtime | junior | mutate | operational |
| junior.gate.department | junior gate department | junior | mutate | operational |
| junior.gate.dojo | junior gate dojo | junior | mutate | operational |
| junior.gate.focus | junior gate focus | junior | mutate | operational |
| junior.gate.internet | junior gate internet | junior | mutate | operational |
| junior.gate.j3 | junior gate j3 | junior | mutate | operational |
| junior.gate.j5 | junior gate j5 | junior | mutate | operational |
| junior.gate.j6 | junior gate j6 | junior | mutate | operational |
| junior.gate.j7 | junior gate j7 | junior | mutate | operational |
| junior.gate.j8 | junior gate j8 | junior | mutate | operational |
| junior.gate.j9 | junior gate j9 | junior | mutate | operational |
| junior.gate.jl | junior gate jl | junior | mutate | operational |
| junior.gate.jo | junior gate jo | junior | mutate | operational |
| junior.gate.jo59 | junior gate jo59 | junior | mutate | operational |
| junior.gate.memory | junior gate memory | junior | mutate | operational |
| junior.gate.model-router | junior gate model-router | junior | mutate | operational |
| junior.gate.orch | junior gate orch | junior | mutate | operational |
| junior.gate.seq | junior gate seq | junior | mutate | operational |
| junior.loop.install | junior loop-install | junior | consequential | experimental |
| junior.memory | junior memory | junior | observe | operational |
| junior.memory_consolidate | junior memory consolidate | junior | mutate | operational |
| junior.prompt | junior prompt | junior | observe | operational |
| junior.state | junior state | junior | observe | operational |
| junior.status | junior status | junior | observe | operational |
| junior.trace | junior trace | junior | observe | operational |
| junior.trace_index | junior trace-index | junior | mutate | operational |
| kernel.list | kernel list | system | observe | operational |
| kernel.set | kernel set | system | consequential | planned |
| kernel.show | kernel show | system | observe | operational |
| key.check | key check | security | record | operational |
| key.list | key list | security | observe | operational |
| key.register | key register | security | mutate | operational |
| knowledge.define | knowledge define | library | record | operational |
| knowledge.history | knowledge history | library | observe | operational |
| knowledge.search | knowledge search | library | observe | operational |
| knowledge.show | knowledge show | library | observe | operational |
| kubernetes.namespaces | kubernetes namespaces | compute | observe | operational |
| kubernetes.resources | kubernetes resources | compute | observe | operational |
| kubernetes.status | kubernetes status | compute | observe | operational |
| lambda.config | lambda config | observability | observe | operational |
| lambda.list | lambda list | observability | observe | operational |
| lambda.logs | lambda logs | observability | observe | operational |
| learning.compatibility | learning compatibility | learning | record | operational |
| learning.confidence-refresh | learning confidence-refresh | learning | record | operational |
| learning.failure | learning failure | learning | record | operational |
| learning.record | learning record | learning | record | operational |
| learning.recovery | learning recovery | learning | record | operational |
| library.acquisition.catalogs.seed.v3 | library catalogs seed | library | record | operational |
| library.acquisition.enqueue.v3 | library acquisition enqueue | library | record | operational |
| library.acquisition.poll.v3 | library acquisition poll | library | record | operational |
| library.acquisition.retry-promotions.v3 | library acquisition retry | library | record | operational |
| library.acquisition.run.v3 | library acquisition run | library | record | operational |
| library.acquisition.source.register.v3 | library source register | library | record | operational |
| library.acquisition.sources.v3 | library source list | library | observe | operational |
| library.acquisition.status.v3 | library acquisition status | library | observe | operational |
| library.coverage.v3 | library coverage | library | observe | operational |
| library.entity.put | library entity put | library | record | operational |
| library.entropy.v3 | library entropy | library | observe | operational |
| library.foundation.seed.v3 | library foundation seed | library | record | operational |
| library.history.v3 | library history | library | observe | operational |
| library.inventory.v3 | library inventory | library | observe | operational |
| library.list | library list | library | observe | operational |
| library.maturity.v3 | library maturity | library | observe | operational |
| library.resilience.v3 | library resilience | library | observe | operational |
| library.resolve.v3 | library resolve | library | observe | operational |
| library.start | library start | library | consequential | planned |
| library.status | library status | library | observe | operational |
| library.stop | library stop | library | consequential | planned |
| library.storage.v3 | library storage status | library | observe | operational |
| library.sync | library sync | library | consequential | planned |
| library.verify.v3 | library verify | library | observe | operational |
| lifecycle.reboot | lifecycle reboot | system | consequential | operational |
| lifecycle.status | lifecycle status | system | observe | operational |
| loop.run | loop run | junior | consequential | experimental |
| loop.status | loop status | junior | observe | operational |
| lxc.images | lxc images | compute | observe | operational |
| lxc.list | lxc list | compute | observe | operational |
| lxc.remove | lxc remove | compute | destructive | experimental |
| lxc.show | lxc show | compute | observe | operational |
| lxc.start | lxc start | compute | mutate | experimental |
| lxc.status | lxc status | compute | observe | operational |
| lxc.stop | lxc stop | compute | mutate | experimental |
| maintenance.run | maintenance run | operations | mutate | operational |
| messaging.mail_queue | messaging mail-queue | messaging | observe | operational |
| messaging.mqtt_publish | messaging mqtt-publish | messaging | record | planned |
| messaging.mqtt_subscribe | messaging mqtt-subscribe | messaging | observe | planned |
| messaging.status | messaging status | messaging | observe | operational |
| mobile.appium | mobile appium | mobile | consequential | planned |
| mobile.emulator | mobile emulator | mobile | consequential | planned |
| mobile.metro | mobile metro | mobile | consequential | planned |
| mobile.publish | mobile publish | mobile | consequential | planned |
| mobile.status | mobile status | mobile | observe | operational |
| mobile.test | mobile test | mobile | observe | planned |
| model.audit | model audit | model | observe | operational |
| model.catalog | model catalog | model | observe | operational |
| model.list | model list | junior | observe | operational |
| model.metrics | model metrics | model | observe | operational |
| model.pull | model pull | model | consequential | experimental |
| model.pull-plan | model pull-plan | model | observe | operational |
| model.remove | model remove | model | destructive | experimental |
| model.route | model route | model | observe | operational |
| model.show | model show | model | observe | operational |
| model.status | model status | model | observe | operational |
| model.tools | model tools | model | observe | operational |
| model.unload | model unload | model | mutate | experimental |
| model.vision | model vision | model | observe | operational |
| module.list | module list | system | observe | operational |
| module.load | module load | system | consequential | experimental |
| module.show | module show | system | observe | operational |
| module.unload | module unload | system | consequential | experimental |
| msc.list | msc list | governance | observe | operational |
| msc.register | msc register | governance | mutate | operational |
| msc.show | msc show | governance | observe | operational |
| msc.template | msc template | governance | observe | operational |
| msc.update | msc update | governance | mutate | operational |
| network.dns | network dns | network | observe | operational |
| network.firewall | network firewall | network | observe | operational |
| network.interfaces | network interfaces | network | observe | operational |
| network.listeners | network listeners | network | observe | operational |
| network.probe | network probe | network | observe | operational |
| network.routes | network routes | network | observe | operational |
| network.status | network status | network | observe | operational |
| objective.define | objective define | library | record | operational |
| objective.history | objective history | library | observe | operational |
| objective.search | objective search | library | observe | operational |
| objective.show | objective show | library | observe | operational |
| observability.alerts | observability alerts | observability | observe | operational |
| observability.logs | observability logs | observability | observe | operational |
| observability.query | observability query | observability | observe | operational |
| observability.status | observability status | observability | observe | operational |
| ontology.across | ontology across | product | observe | operational |
| ontology.down | ontology down | product | observe | operational |
| ontology.experience | ontology experience | product | observe | operational |
| ontology.journey | ontology journey | product | observe | operational |
| ontology.neighbors | ontology neighbors | product | observe | operational |
| ontology.node | ontology node | product | observe | operational |
| ontology.page | ontology page | product | observe | operational |
| ontology.search | ontology search | product | observe | operational |
| ontology.traverse | ontology traverse | product | observe | operational |
| ontology.up | ontology up | product | observe | operational |
| operation.define | operation define | library | record | operational |
| operation.history | operation history | library | observe | operational |
| operation.search | operation search | library | observe | operational |
| operation.show | operation show | library | observe | operational |
| orient.score | orient score | observability | observe | operational |
| ownership.show | ownership show | governance | observe | operational |
| pack.activate | pack activate | library | record | operational |
| pack.define | pack define | library | record | operational |
| pack.history | pack history | library | observe | operational |
| pack.search | pack search | library | observe | operational |
| pack.show | pack show | library | observe | operational |
| package.install | package install | system | consequential | planned |
| package.list | package list | system | observe | operational |
| package.remove | package remove | system | destructive | planned |
| package.show | package show | system | observe | operational |
| package.upgrade | package upgrade | system | consequential | planned |
| package.verify | package verify | system | observe | operational |
| pi.fetch | pi fetch | device | mutate | experimental |
| pi.flash | pi flash | device | destructive | planned |
| pi.images | pi images | device | observe | operational |
| pi.provision | pi provision | device | consequential | planned |
| pilot.efficiency | pilot efficiency | governance | observe | operational |
| pilot.tune | pilot tune | governance | observe | operational |
| podman.container.list | podman container-list | compute | observe | operational |
| podman.image.list | podman image-list | compute | observe | operational |
| podman.network.list | podman network-list | network | observe | operational |
| podman.status | podman status | compute | observe | operational |
| podman.volume.list | podman volume-list | storage | observe | operational |
| policy.define | policy define | library | record | operational |
| policy.history | policy history | library | observe | operational |
| policy.search | policy search | library | observe | operational |
| policy.show | policy show | library | observe | operational |
| policy.test | policy test | governance | observe | operational |
| process.list | process list | system | observe | operational |
| process.show | process show | system | observe | operational |
| process.signal | process signal | system | consequential | planned |
| product.deploy | product deploy | product | consequential | planned |
| product.readiness | product readiness | product | observe | operational |
| product.status | product status | product | observe | operational |
| product.test | product test | product | observe | operational |
| qualification.define | qualification define | library | record | operational |
| qualification.history | qualification history | library | observe | operational |
| qualification.search | qualification search | library | observe | operational |
| qualification.show | qualification show | library | observe | operational |
| readiness.audit | readiness audit | governance | observe | operational |
| readiness.can-admit | readiness can-admit | governance | observe | operational |
| recipe.define | recipe define | library | record | operational |
| recipe.history | recipe history | library | observe | operational |
| recipe.search | recipe search | library | observe | operational |
| recipe.show | recipe show | library | observe | operational |
| redact.add | redact add | security | record | operational |
| redact.patterns | redact patterns | security | observe | operational |
| redact.scrub | redact scrub | security | observe | operational |
| redact.test | redact test | security | observe | operational |
| registry.images | registry images | edge | observe | operational |
| registry.status | registry status | edge | observe | operational |
| relation.add | library relation add | library | record | operational |
| repo.diff | repo diff | product | observe | operational |
| repo.list | repo list | product | observe | operational |
| repo.log | repo log | product | observe | operational |
| repo.status | repo status | product | observe | operational |
| repo.task.check | repo task check | product | mutate | operational |
| repo.task.list | repo task list | product | observe | operational |
| repo.task.run | repo task run | product | consequential | operational |
| request.list | request list | governance | observe | operational |
| request.replay | request replay | governance | observe | operational |
| root.list | root list | filesystem | observe | operational |
| scheduler.create | scheduler create | system | consequential | planned |
| scheduler.cron | scheduler cron-list | system | observe | operational |
| scheduler.remove | scheduler remove | system | destructive | planned |
| scheduler.status | scheduler status | system | observe | operational |
| seat.acquire | seat acquire | governance | record | operational |
| seat.hold | seat hold | governance | mutate | operational |
| seat.list | seat list | governance | observe | operational |
| seat.release | seat release | governance | record | operational |
| security.adversarial.v3 | security adversarial | security | record | operational |
| security.affected.v3 | security affected-closure | security | observe | operational |
| security.audit.device | security audit device | security | consequential | experimental |
| security.audit.lan-owned | security audit lan-owned | security | consequential | experimental |
| security.bind.v3 | security bind | security | record | operational |
| security.confrontations | security confrontations | security | observe | operational |
| security.dependency.v3 | security dependency | security | observe | operational |
| security.encryption | security encryption | security | observe | operational |
| security.exception.v3 | security exception | security | consequential | operational |
| security.harden | security harden | security | consequential | operational |
| security.intake.v3 | security intake | security | record | operational |
| security.investigate.v3 | security investigate | security | record | operational |
| security.nightly.v3 | security nightly | security | record | operational |
| security.posture.v3 | security posture | security | observe | operational |
| security.quarantine | security quarantine | security | consequential | operational |
| security.rescan.v3 | security rescan | security | record | operational |
| security.revocation.v3 | security revoke | security | consequential | operational |
| security.runtime.v3 | security runtime | security | record | operational |
| security.sandbox.v3 | security sandbox | security | record | operational |
| security.scan | security scan | security | observe | operational |
| security.static.v3 | security static | security | record | operational |
| security.status | security status | security | observe | operational |
| security.update.v3 | security update | security | record | operational |
| seo.status | seo status | product | observe | operational |
| service.disable | service disable | system | consequential | planned |
| service.enable | service enable | system | consequential | planned |
| service.list | service list | system | observe | operational |
| service.logs | service logs | system | observe | operational |
| service.restart | service restart | system | consequential | experimental |
| service.start | service start | system | consequential | experimental |
| service.status | service status | system | observe | operational |
| service.stop | service stop | system | consequential | experimental |
| session.list | session list | system | observe | operational |
| smith.findings.v3 | smith findings | security | observe | operational |
| smith.scan.v3 | smith scan | security | record | operational |
| smith.status.v3 | smith status | security | observe | operational |
| snap.list | snap list | system | observe | operational |
| snap.show | snap show | system | observe | operational |
| stack.deploy | stack deploy | container | consequential | planned |
| stack.list | stack list | container | observe | operational |
| stack.remove | stack remove | container | destructive | experimental |
| stack.status | stack status | container | observe | operational |
| storage.deduplicate.v3 | storage deduplicate | storage | record | operational |
| storage.devices | storage devices | storage | observe | operational |
| storage.format | storage format | storage | destructive | planned |
| storage.garbage-collect.v3 | storage garbage-collect | storage | record | operational |
| storage.health | storage health | storage | observe | operational |
| storage.mounts | storage mounts | storage | observe | operational |
| storage.prepare | storage prepare | storage | destructive | planned |
| storage.rebalance.v3 | storage rebalance | storage | record | operational |
| storage.scrub.v3 | storage scrub | storage | record | operational |
| storage.status | storage status | storage | observe | operational |
| surface.audit | surface audit | system | observe | operational |
| surface.list | surface list | system | observe | operational |
| surface.show | surface show | system | observe | operational |
| swarm.service.list | swarm service list | container | observe | operational |
| swarm.service.logs | swarm service logs | container | observe | operational |
| swarm.service.rollback | swarm service rollback | container | consequential | experimental |
| swarm.service.scale | swarm service scale | container | consequential | experimental |
| swarm.service.show | swarm service show | container | observe | operational |
| sysctl.list | sysctl list | system | observe | operational |
| sysctl.set | sysctl set | system | consequential | experimental |
| sysctl.show | sysctl show | system | observe | operational |
| system.doctor | system doctor | system | observe | operational |
| system.events | system events | system | observe | operational |
| system.index.build | system index build | system | record | operational |
| system.inventory | system inventory | system | observe | operational |
| system.log | system log | system | record | operational |
| system.reboot.install | system reboot-install | system | consequential | experimental |
| system.station | system station | system | observe | operational |
| system.status | system status | system | observe | operational |
| tasks.list | tasks list | governance | observe | operational |
| ticket.score | ticket score | audit | observe | operational |
| timer.list | timer list | system | observe | operational |
| timer.logs | timer logs | system | observe | operational |
| timer.status | timer status | system | observe | operational |
| token.session | token session | governance | observe | operational |
| token.status | token status | governance | observe | operational |
| toolchain.status | toolchain status | system | observe | operational |
| transfer.status | transfer status | governance | observe | operational |
| unit.disable | unit disable | system | mutate | experimental |
| unit.enable | unit enable | system | mutate | experimental |
| unit.list | unit list | system | observe | operational |
| unit.logs | unit logs | system | observe | operational |
| unit.mask | unit mask | system | mutate | experimental |
| unit.restart | unit restart | system | mutate | experimental |
| unit.show | unit show | system | observe | operational |
| unit.start | unit start | system | mutate | experimental |
| unit.stop | unit stop | system | mutate | experimental |
| unit.unmask | unit unmask | system | mutate | experimental |
| user.create | user create | system | consequential | planned |
| user.disable | user disable | system | destructive | planned |
| user.list | user list | system | observe | operational |
| user.show | user show | system | observe | operational |
| vault.list | vault list | security | observe | operational |
| vault.remove | vault remove | security | destructive | planned |
| vault.rotate | vault rotate | security | consequential | planned |
| vault.status | vault status | security | observe | operational |
| vault.store | vault store | security | consequential | planned |
| version.define | version define | library | record | operational |
| version.history | version history | library | observe | operational |
| version.search | version search | library | observe | operational |
| version.show | version show | library | observe | operational |
| video.catalog | video catalog | junior | observe | operational |
| video.pipeline-verify | video pipeline-verify | junior | mutate | operational |
| video.plan-sample | video plan-sample | junior | observe | operational |
| video.render-themed-video | video render-themed-video | junior | mutate | operational |
| video.render-video | video render-video | junior | mutate | operational |
| video.sample-video | video sample-video | junior | mutate | operational |
| vm.create | vm create | compute | consequential | operational |
| vm.destroy | vm destroy | compute | destructive | operational |
| vm.images | vm images | compute | observe | operational |
| vm.ip | vm ip | compute | observe | operational |
| vm.list | vm list | compute | observe | operational |
| vm.show | vm show | compute | observe | operational |
| vm.snapshot | vm snapshot | compute | mutate | experimental |
| vm.ssh | vm ssh | compute | consequential | planned |
| vm.start | vm start | compute | consequential | experimental |
| vm.stop | vm stop | compute | consequential | experimental |
| voice.catalog | voice catalog | junior | observe | operational |
| voice.compose | voice compose | junior | observe | operational |
| voice.convert-sample | voice convert-sample | junior | observe | operational |
| voice.create-sample | voice create-sample | junior | observe | operational |
| voice.demo | voice demo | junior | observe | operational |
| voice.deploy | voice deploy | junior | consequential | planned |
| voice.junior-profile | voice junior-profile | junior | observe | operational |
| voice.pipeline-verify | voice pipeline-verify | junior | mutate | operational |
| voice.render-sample | voice render-sample | junior | mutate | operational |
| voice.revoke | voice revoke | junior | mutate | planned |
| voice.train-authorized | voice train-authorized | junior | consequential | planned |
| voice.train-sample | voice train-sample | junior | observe | operational |
| volume.create | volume create | storage | mutate | experimental |
| volume.list | volume list | storage | observe | operational |
| volume.remove | volume remove | storage | destructive | experimental |
| volume.show | volume show | storage | observe | operational |
| vpn.provision | vpn provision | network | consequential | planned |
| vpn.status | vpn status | network | observe | operational |
| vpn.wireguard | vpn wireguard | network | observe | operational |
| work.approve | work approve | work | mutate | operational |
| work.check | work check | work | record | operational |
| work.checkin | work checkin | work | record | operational |
| work.claim | work claim | work | mutate | operational |
| work.complete | work complete | work | mutate | operational |
| work.from_plan | work from-plan | work | mutate | operational |
| work.generate.benchmark | work generate benchmark | factory | record | operational |
| work.generate.coverage | work generate coverage | factory | record | operational |
| work.generate.entropy | work generate entropy | factory | record | operational |
| work.generate.repair | work generate repair | factory | record | operational |
| work.generate.resilience | work generate resilience | factory | record | operational |
| work.generate.retirement | work generate retirement | factory | record | operational |
| work.generate.security | work generate security | factory | record | operational |
| work.generate.upgrade | work generate upgrade | factory | record | operational |
| work.intake | work intake | work | observe | operational |
| work.next | work next | work | observe | operational |
| work.propose | work propose | work | record | operational |
| work.queue | work queue | work | observe | operational |
| work.scope | work scope | work | mutate | operational |
| worker.loop | worker loop | governance | mutate | operational |
