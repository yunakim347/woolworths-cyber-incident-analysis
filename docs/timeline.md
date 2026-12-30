# Woolworths cyber incidents, December 2026: public timeline

This timeline uses only public information, checked on 30 December 2026. Each entry is labelled by how reliable the source is:

- **Company**: stated by Woolworths Group (ASX announcements, CEO statements)
- **Government**: stated by Australian government officials
- **Media**: reported by news outlets, not confirmed by the company
- **Claim**: made by an attacker or a researcher and **not verified**

This is an educational case study. I have no access to Woolworths systems or data, and nothing here describes how the attackers got in, because that has not been made public.

## Before the incidents

| Date (2026) | Event | Source type |
|---|---|---|
| 16 Nov | ABC News reported unauthorised transactions on digital gift cards bought through Everyday Rewards. No link to the December incidents has been established. | Media |

## First incident: customer database

| Date (2026) | Event | Source type |
|---|---|---|
| 3 Dec | Technology staff detected unusual activity in the evening. | Company |
| 4 Dec | Woolworths confirmed an external party accessed its customer database and told the ASX. About 14 million Australian member and customer records were held in it. Accessed: names, dates of birth, addresses, email addresses, phone numbers and Everyday Rewards numbers. Not affected: card and bank details, passwords, transaction histories. The Everyday Rewards site and app were restricted as a precaution. | Company |
| 4 Dec | The CEO said no ransom demand had been received and that the company does not pay ransoms. The Australian Cyber Security Centre and the privacy regulator were notified. | Company |
| 7 Dec | Woolworths said a sample of purported customer data appeared online and it had not verified it. A seller calling themselves "KrimCo" advertised about 93 GB of data for sale. | Company / Claim |

## Second incident: operations

| Date (2026) | Event | Source type |
|---|---|---|
| 8 Dec | Woolworths told the ASX it was investigating possible unauthorised activity on other systems. It isolated affected systems and suspended online shopping and Everyday Rewards services in Australia and New Zealand. Stores stayed open. | Company |
| 9 Dec | The Home Affairs Minister said the national coordination mechanism had been convened. | Government |
| 11 Dec | The Guardian reported, citing internal documents, that more than 20 systems were down, including inventory and delivery systems. | Media |
| 14 Dec | Woolworths estimated a sales loss of about A$180 million for 8-13 December (about A$140 million in Australian Food) and said it found unauthorised access to its systems. It did not say how the attackers got in. | Company |
| 15-16 Dec | Supply gaps reported in Sydney, Melbourne, south-east Queensland and South Australia. Distribution centres rerouted stock using manual and existing systems. | Company |
| 16 Dec | The CEO said online shopping would not return before 2027 and would come back in stages once confirmed safe. Credit card information was not accessed. Hundreds of engineers and outside experts were working in shifts with government support. A range of products could be ordered through DoorDash as a stopgap. | Company |
| 17 Dec | In a TV interview the CEO said she expected online and back-end systems to return within the first few weeks of the new year, without giving an exact deadline. | Media |
| 18 Dec | New Zealand distribution systems resumed; online ordering stayed disabled. | Company / Media |

## What is not known

- How the attackers gained access, and whether the 8 December activity continued the first intrusion.
- Who is responsible. Authorities had not named anyone as of mid-December.
- The full extent of the data accessed. Woolworths said it could not share more while systems were offline and the investigation continued.
- When online services will fully return. The CEO has given expectations (a hope of "well before Easter", and "the first few weeks of the new year" as reported on 17 December), but no committed date.

## Why this matters for my project

The incident is mainly an **availability and recovery** story. The company shut systems down to contain the attack, and recovery meant deciding when each system was safe to bring back. My tools look at that decision: finding signs of account-based persistence in logs (tool A) and a checklist that must pass before a system is restored (the "recovery gate").

## Sources

- Woolworths Group, CEO update, 16 December 2026: https://woolworthsgroup.com.au/au/en/our-newsroom/media-releases/latest-news/2026/ASX-annoucement-Woolworths-Group-provides-further-update-on-criminal-cyber-incidents.html
- Wikipedia, "2026 Woolworths cyber attacks" (summary of dated reports, with company, government and media items): https://en.wikipedia.org/wiki/2026_Woolworths_cyber_attacks
- ABC News, 16 December 2026: https://www.abc.net.au/news/2026-12-16/woolworths-delays-online-shopping-restart-until-2027/107501788
- Yahoo News Australia, 17 December 2026: https://au.news.yahoo.com/woolies-online-weeks-boss-205202189.html
- BleepingComputer, 15 December 2026: https://bleepingcomputer.com/news/security/woolworths-reports-180-million-sales-loss-after-cyberattacks
