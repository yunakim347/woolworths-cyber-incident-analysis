# Impact analysis: Woolworths cyber incidents, December 2026

This report uses only public information, checked on 30 December 2026. Every number has a source label:

- **Company**: stated by Woolworths Group (ASX announcements, CEO statements)
- **Media**: reported by news outlets, not confirmed by the company
- **My calculation**: simple arithmetic I did on public numbers
- **Claim**: made by an attacker and **not verified**

I have no access to Woolworths systems or data. How the attackers got in has not been made public, so this report does not guess. The timeline is in [timeline.md](timeline.md).

## Summary

Two separate incidents hit Woolworths in December 2026. The first (4 December) was **a confidentiality problem**: an outsider accessed a customer database. The second (8 December) was **an availability problem**: Woolworths shut down online shopping and isolated systems, which also disturbed warehouses, stock and deliveries. The second incident cost far more in sales. The main lesson for a security student is that containing an attack (switching systems off) and recovering from it (knowing when each system is safe to switch on) are two different jobs, and the second one took much longer.

## Key numbers

| Item | Value | Source | Notes |
|---|---|---|---|
| Customer records in the accessed database | about 14 million (Australia only) | Company | "Up to" figure at the time of disclosure. New Zealand customers were not affected. |
| Data accessed | name, date of birth, address, email, phone number, Everyday Rewards number | Company | Card details, bank details and passwords were stated as not affected. |
| Group sales impact, 8-13 Dec | about A$180 million | Company | An estimate of lost sales, **not** a profit loss and not money stolen. |
| Of which Australian Food | about A$140 million | Company | |
| Share of last year's sales | about 0.25% | My calculation | A$180m divided by FY26 group sales of A$71.5bn (a figure reported by media). |
| Average per day over 6 days | about A$30 million | My calculation | Rough. It assumes the loss was spread evenly. |
| Online shopping offline | at least 22 days (8 Dec to 30 Dec) | My calculation | Still offline when this report was written. |
| Claimed stolen data for sale | about 93 GB | Claim | From a seller called "KrimCo". Not verified. |
| Insurance | insurers notified | Company | Any payout is separate from the sales figure and is not known. |

The A$180 million covers only the first six days. The company said further impact on sales and earnings was expected until online services and systems were restored, so the final cost is **not known**.

## Impact by area

| Area | What happened | Source |
|---|---|---|
| Customer privacy | Contact details and loyalty numbers were exposed. The company said the main risk is phishing emails, texts and calls pretending to be Woolworths. A sample of purported data appeared online and was not verified. | Company |
| Online shopping | Closed from 8 December in Australia and New Zealand, for Woolworths, BIG W and Milkrun. Orders that could not be filled were refunded. | Company / Media |
| Stores | Stayed open, but some had gaps on shelves because the systems behind stock and delivery were affected. | Company / Media |
| Supply chain | Distribution centres stayed open and used manual and existing systems to move stock. | Company |
| Loyalty program | The Everyday Rewards app and website were taken offline. Rewards dollars could be used in store again by 14 December. | Company |
| Alternatives for customers | Some products could be ordered through DoorDash from 16 December. | Company |
| Restore time | The CEO said online services would not return before 2027 and would come back in stages once safe. Later, media reported she expected the first few weeks of the new year, with no exact deadline. | Company / Media |

## Looking at it through confidentiality, integrity and availability

- **Confidentiality** (keeping data private): affected by the first incident. A customer database was accessed. The company says payment data and passwords were not in it, which limited the damage.
- **Availability** (systems working when needed): the biggest impact. Shutting systems down protected the company but stopped sales. Because modern supermarkets depend on many connected systems, the effect reached stock on shelves, not just the website.
- **Integrity** (data and systems not changed by attackers): **not known**. Nothing public says whether data or systems were altered.

## What the response looked like (observations, not grades)

These are things the public record shows. I cannot judge how well the response was done, because I do not know what the company knew at each point.

1. **Fast disclosure.** Unusual activity was detected on the evening of 3 December and the ASX was told on 4 December.
2. **Regulators were told.** The company said it notified the national cyber agency and the privacy regulator, and the government convened a national coordination mechanism by 9 December.
3. **Containment by isolation.** On 8 December, affected systems were isolated and online services suspended. This is a trade: less risk of spread, but a large loss of sales (see the numbers above).
4. **Staged recovery.** The company said services would return one by one "once we know they are safe", not all at once.
5. **Workarounds.** Manual stock routing in distribution centres, in-store rewards, and DoorDash delivery kept some service going.
6. **Changing expectations.** Over about two weeks the public message moved from "no timeline" (14 Dec) to "not before the new year" (16 Dec) to "first few weeks of the new year" (17 Dec, media). Early in a recovery, honest uncertainty is hard to avoid, but customers had to plan around it.

## Lessons I take from it (my own interpretation)

- **Plan the restore, not only the shutdown.** Isolating systems is fast. Deciding that a system is clean enough to switch on again is slow and needs evidence.
- **Look for what the attacker left behind.** If a system comes back with a hidden admin account or scheduled task, the incident is not over. This is what my [log hunter](tool-a-log-hunter.md) looks for, using synthetic logs.
- **Use a written gate.** A checklist with clear stop rules, and reviewer notes on every finding, makes the restore decision explainable. This is the idea behind my [recovery gate](recovery-gate.md).
- **Store less.** The company said card and bank details were not in the stolen database. Keeping sensitive data in separate places limits what one breach can reveal.
- **Dependencies matter.** One group of systems going down affected stock, deliveries and loyalty at the same time. Mapping these dependencies before an incident would help decide what to restore first.

## What my project does not show

- It does not show how the attackers got in, who they are, or how Woolworths decided to restore each system. None of that is public.
- The tools use **synthetic logs and my own simple rules**. They are a learning model of a recovery decision, not a copy of what Woolworths did, and they would not have prevented this incident.
- Numbers are as of 30 December 2026 and will change. The final cost, the full data impact and the restore date are still unknown.

## Sources

- Woolworths Group, "Friday 4 December 2026" incident statement: https://woolworthsgroup.com.au/au/en/our-newsroom/media-releases/latest-news/2026/woolworths-group-cyber-incident.html
- Woolworths Group, CEO update, 16 December 2026: https://woolworthsgroup.com.au/au/en/our-newsroom/media-releases/latest-news/2026/ASX-annoucement-Woolworths-Group-provides-further-update-on-criminal-cyber-incidents.html
- BleepingComputer, A$180 million sales loss: https://www.bleepingcomputer.com/news/security/woolworths-reports-180-million-sales-loss-after-cyberattacks/
- Insurance Business Australia, 14 December 2026: https://www.insurancebusinessmag.com/au/news/cyber/woolworths-shares-plummet-as-cyber-loss-hits-180-million-600916.aspx
- Kalkine, sales impact and FY26 group sales: https://kalkine.com.au/news/retail/how-much-has-the-cyber-incident-affected-woolworths-asxwow-sales
- eSecurityPlanet, sales shortfall is not a profit loss: https://www.esecurityplanet.com/threats/news-woolworths-cyberattack-sales-impact/
- TechRadar, sample of data published online: https://techradar.com/pro/security/woolworths-shuts-loyalty-scheme-following-cyberattack-australian-supermarket-giant-says-customer-data-sample-published-online
- SBS News, stock shortages and DoorDash: https://www.sbs.com.au/news/article/woolworths-warns-grocery-shortages-cyber-attack-disrupts-services/3hmma05a1
- Retail World, 17 December 2026: https://retailworldmagazine.com.au/woolworths-online-shopping-wont-return-until-2027/
- Yahoo News Australia, 17 December 2026: https://au.news.yahoo.com/woolies-online-weeks-boss-205202189.html
