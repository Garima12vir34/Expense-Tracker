require('dotenv').config();

const express = require('express');
const db = require('./config/db');
const app = express();
const path = require('path');
const bcrypt = require('bcrypt');
const session = require('express-session');
const MySQLStore = require('express-mysql-session')(session);

const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function isValidDateString(val) {
    return typeof val === 'string' &&
        /^\d{4}-\d{2}-\d{2}$/.test(val) &&
        !Number.isNaN(Date.parse(val));
}

app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

app.set("trust proxy", 1);

const sessionStore = new MySQLStore({
    createDatabaseTable: true,
    clearExpired: true,
    expiration: 24 * 60 * 60 * 1000
}, db.promise());

app.use(session({
    secret: process.env.SESSION_SECRET,
    store: sessionStore,
    resave: false,
    saveUninitialized: false,
    cookie: {
        maxAge: 24 * 60 * 60 * 1000,
        httpOnly: true,
        secure: process.env.NODE_ENV === "production",
        sameSite: "lax"
    }
}));
function requireLogin(req,res,next){
    if(!req.session.user_id){
        if(req.originalUrl.startsWith('/api/')){
            return res.status(401).json({
                success:false,
                message:'Please Login First'
            });
        }
        return res.redirect('/');
    }
    next();
}
app.get('/',(req,res)=>{
    res.sendFile(path.join(__dirname,'views','/index.html'));
});
app.get('/signUp',(req,res)=>{
    res.sendFile(path.join(__dirname,'views','/signup.html'));
});
app.get('/login',(req,res)=>{
    res.sendFile(path.join(__dirname,'views','/login.html'));
});
app.get('/home',requireLogin,(req,res)=>{
    res.sendFile(path.join(__dirname,'views','/home.html'));
});
app.get('/expenses',requireLogin,(req,res)=>{
    res.sendFile(path.join(__dirname,'views','/expenses.html'));
});
app.get('/profile',requireLogin,(req,res)=>{
    res.sendFile(path.join(__dirname,'views','/profile.html'));
});
app.get('/reports',requireLogin,(req,res)=>{
    res.sendFile(path.join(__dirname,'views','/reports.html'));
});
app.get('/income',requireLogin,(req,res)=>{
    res.sendFile(path.join(__dirname,'views','/income.html'));
});
app.get('/budget',requireLogin,(req,res)=>{
    res.sendFile(path.join(__dirname,'views','/budget.html'));
});
app.post('/api/signup',async (req,res)=>{
   const username=typeof req.body.username==='string'?req.body.username.trim():'';
   const email=typeof req.body.email==='string'?req.body.email.trim():'';
   const password=typeof req.body.password==='string'?req.body.password:'';
   if(!username || username.length<3){
    return res.status(400).json({
        success:false,
        message:'Username must be at least 3 characters long.'
    });
   }
   if(!email || !emailPattern.test(email)){
    return res.status(400).json({
        success:false,
        message:'Enter a valid Email Address.'
    });
   }
   if(!password || password.length<8){
    return res.status(400).json({
        success:false,
        message:'Password must be at least 8 characters long.'
    });
   }
   try{
    const [existing] = await db.promise().query(
        "SELECT user_id FROM users WHERE email=?",
        [email]
    );
    if(existing.length>0){
      return res.json({
        success:false,
        message:'Account already exists. Please Login.'
      })
    }
    const hashedpassword= await bcrypt.hash(password,10);
    await db.promise().query(
        "INSERT INTO users(username, email,password) VALUES(?,?,?)",
        [username,email,hashedpassword]
    );
    return res.json({
        success:true,
        message:'Account created successfully. Please Login.'
    });
   }catch(err){
    console.log(err);
    res.status(500).json({
        success:false,
        message:'Server Error. Please Try Again.'
    });
   }
});

app.post('/api/login',async(req,res)=>{
   const email=typeof req.body.email==='string'?req.body.email.trim():'';
   const password=typeof req.body.password==='string'?req.body.password:'';
   const {remember}=req.body;
   if(!email || !emailPattern.test(email) || !password){
    return res.status(400).json({
        success:false,
        message:'Enter valid Email Address and Password.'
    });
   }
   try{
    const[existing]=await db.promise().query(
        "SELECT * from users WHERE email=?",
        [email]
    );
    if(existing.length==0){
        return res.json({
            success:false,
            message:'Account does not exist. Please Sign Up.'
        });
    }
    const user=existing[0];
    const match=await bcrypt.compare(password,user.password);
    if(!match){
        return res.json({
            success:false,
            message:'Incorrect Password. Enter Correct Password.'
        });
    }
    req.session.user_id=user.user_id;
    req.session.username=user.username;
    req.session.email=user.email;
    if(remember){
       req.session.cookie.maxAge=30*24*60*60*1000;
    }else{
      req.session.cookie.expires=false;
    }
    return res.json({
        success:true,
        message:'Login Successful',
    })
   }catch(err){
     console.error("LOGIN ERROR:");
      console.error(err);
      return res.status(500).json({
        success:false,
        message:'Server Error. Please Try Again.'
      })
   }
})

app.post('/api/logout',(req,res)=>{
    req.session.destroy(err=>{
        if(err){
            return res.status(500).json({
                success:false,
                message:'Unable to logout.'
            });
        }
        res.clearCookie('connect.sid');
        return res.json({
            success:true,
            message:'Logged out successfully.'
        });
    });
});

app.get('/logout',(req,res)=>{
    req.session.destroy(()=>{
        res.clearCookie('connect.sid');
        res.redirect('/');
    });
});

function pad2(n){
    return String(n).padStart(2,'0');
}
function formatMonthLabel(year,month){
    const names=['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
    return `${names[month-1]} ${year}`;
}
function getMonthBounds(year,month){
    const startDate=`${year}-${pad2(month)}-01`;
    const nextYear=month===12?year+1:year;
    const nextMonth=month===12?1:month+1;
    const nextStartDate=`${nextYear}-${pad2(nextMonth)}-01`;
    const prevYear=month===1?year-1:year;
    const prevMonth=month===1?12:month-1;
    const prevStartDate=`${prevYear}-${pad2(prevMonth)}-01`;
    const prevNextStartDate=startDate;
    const daysInMonth=new Date(year,month,0).getDate();
    return {startDate,nextStartDate,prevYear,prevMonth,prevStartDate,prevNextStartDate,daysInMonth};
}
function buildPredictions({year,month,todayYear,todayMonth,todayDay,daysInMonth,totalIncome,totalExpense,expenseCount,totalBudget,historicalMonths}){
    const isCurrentMonth=year===todayYear && month===todayMonth;
    const isPastMonth=year<todayYear || (year===todayYear && month<todayMonth);
    const isFutureMonth=year>todayYear || (year===todayYear && month>todayMonth);

    if(isFutureMonth){
        return {
            hasEnoughData:false,
            isEstimate:true,
            isCompletedMonth:false,
            reason:'Not enough data to make a reliable prediction. This month has not started yet.',
            daysElapsed:0,
            daysInMonth
        };
    }

    if(isPastMonth){
        if(expenseCount===0 && totalIncome===0){
            return {
                hasEnoughData:false,
                isEstimate:true,
                isCompletedMonth:true,
                reason:'Not enough data to make a reliable prediction. No transactions were recorded in this month.',
                daysElapsed:daysInMonth,
                daysInMonth
            };
        }
        const netSavings=totalIncome-totalExpense;
        const likelyToExceedBudget=totalBudget>0?totalExpense>totalBudget:null;
        return {
            hasEnoughData:true,
            isEstimate:false,
            isCompletedMonth:true,
            estimatedExpenses:Number(totalExpense.toFixed(2)),
            expectedRemainingBalance:Number(netSavings.toFixed(2)),
            estimatedSavings:Number(netSavings.toFixed(2)),
            likelyToExceedBudget,
            projectedOverrun:totalBudget>0?Number(Math.max(totalExpense-totalBudget,0).toFixed(2)):0,
            dailyAverage:Number((totalExpense/daysInMonth).toFixed(2)),
            historicalAverage:null,
            daysElapsed:daysInMonth,
            daysInMonth,
            explanation:`This month is complete. Final recorded expenses were ₹${totalExpense.toFixed(2)} across ${daysInMonth} days (₹${(totalExpense/daysInMonth).toFixed(2)}/day average).`
        };
    }

    const daysElapsed=Math.max(1,Math.min(todayDay,daysInMonth));
    const hasHistory=historicalMonths.length>0;
    const enoughCurrentData=expenseCount>=2 || (expenseCount>=1 && (daysElapsed>=3 || hasHistory));

    if(!enoughCurrentData){
        return {
            hasEnoughData:false,
            isEstimate:true,
            isCompletedMonth:false,
            reason:'Not enough data to make a reliable prediction. Add at least 2 expenses (or build prior month history) to generate an estimate.',
            daysElapsed,
            daysInMonth
        };
    }

    const dailyAverage=totalExpense/daysElapsed;
    const paceEstimate=dailyAverage*daysInMonth;
    const historicalAverage=hasHistory
        ? historicalMonths.reduce((s,m)=>s+Number(m.total),0)/historicalMonths.length
        : null;

    let estimatedExpenses=paceEstimate;
    let explanation='';
    if(hasHistory && historicalAverage!==null){
        const paceWeight=Math.max(0.25,Math.min(1,daysElapsed/daysInMonth));
        const blended=(paceEstimate*paceWeight)+(historicalAverage*(1-paceWeight));
        estimatedExpenses=Math.max(totalExpense,blended);
        explanation=`Calculated from your current pace (₹${totalExpense.toFixed(2)} over ${daysElapsed} day${daysElapsed>1?'s':''} = ₹${dailyAverage.toFixed(2)}/day × ${daysInMonth} days, weighted ${Math.round(paceWeight*100)}%) blended with your ${historicalMonths.length}-month historical average of ₹${historicalAverage.toFixed(2)} (${Math.round((1-paceWeight)*100)}%).`;
    }else{
        estimatedExpenses=Math.max(totalExpense,paceEstimate);
        explanation=`Calculated from your current daily spending rate: ₹${totalExpense.toFixed(2)} spent over ${daysElapsed} elapsed day${daysElapsed>1?'s':''} (₹${dailyAverage.toFixed(2)}/day) projected across all ${daysInMonth} days of the month.`;
    }

    estimatedExpenses=Number(estimatedExpenses.toFixed(2));
    const expectedRemainingBalance=Number((totalIncome-estimatedExpenses).toFixed(2));
    const estimatedSavings=expectedRemainingBalance;
    const likelyToExceedBudget=totalBudget>0?estimatedExpenses>totalBudget:null;
    const projectedOverrun=totalBudget>0?Number(Math.max(estimatedExpenses-totalBudget,0).toFixed(2)):0;

    return {
        hasEnoughData:true,
        isEstimate:true,
        isCompletedMonth:false,
        estimatedExpenses,
        expectedRemainingBalance,
        estimatedSavings,
        likelyToExceedBudget,
        projectedOverrun,
        dailyAverage:Number(dailyAverage.toFixed(2)),
        historicalAverage:historicalAverage!==null?Number(historicalAverage.toFixed(2)):null,
        daysElapsed,
        daysInMonth,
        explanation
    };
}
function buildCompanionInsights({monthLabel,totalIncome,totalExpense,prevTotalExpense,totalBudget,budgetCategories,categoryMap,prevCategoryMap,transactionCount,predictions}){
    const insights=[];
    let mood='happy';
    let statusLabel='On Track';

    if(transactionCount===0){
        return {
            name:'Pilot',
            mood:'neutral',
            statusLabel:'Ready to Track',
            insights:[
                {
                    id:'empty-month',
                    mood:'neutral',
                    title:`Fresh Start for ${monthLabel}`,
                    message:`No transactions recorded for ${monthLabel} yet. Add your income or first expense so I can track your progress and spot trends!`,
                    tip:'Logging expenses daily helps me predict your month-end balance accurately.',
                    actionText:'Add Expense',
                    actionHref:'/expenses'
                },
                {
                    id:'empty-budget',
                    mood:'neutral',
                    title:'Plan Ahead',
                    message:'Setting a monthly budget takes less than a minute and helps keep impulse spending in check.',
                    tip:'Try allocating budgets for your top 3 categories first.',
                    actionText:'Set Budget',
                    actionHref:'/budget'
                }
            ]
        };
    }

    // 1. Category budget alerts (highest priority warnings)
    const sortedBudgetCats=[...budgetCategories].sort((a,b)=>b.percentage-a.percentage);
    for(const cat of sortedBudgetCats){
        if(cat.budget>0 && cat.percentage>=100){
            mood='alert';
            statusLabel='Budget Exceeded';
            insights.push({
                id:`cat-over-${cat.category}`,
                mood:'alert',
                title:`${cat.category} Budget Exceeded`,
                message:`Heads up! You've spent ₹${cat.spent.toFixed(0)} of your ₹${cat.budget.toFixed(0)} ${cat.category} budget (${cat.percentage.toFixed(0)}%).`,
                tip:`Pause non-essential ${cat.category.toLowerCase()} purchases for the rest of ${monthLabel}.`,
                actionText:`Review ${cat.category}`,
                actionHref:'/expenses'
            });
            break;
        }else if(cat.budget>0 && cat.percentage>=80){
            if(mood==='happy'){ mood='cautious'; statusLabel='Watch Budget'; }
            insights.push({
                id:`cat-near-${cat.category}`,
                mood:'cautious',
                title:`${cat.category} Budget Alert`,
                message:`Careful! You've already used ${cat.percentage.toFixed(0)}% of your monthly ${cat.category} budget (₹${cat.spent.toFixed(0)} of ₹${cat.budget.toFixed(0)}).`,
                tip:`You have ₹${Math.max(cat.remaining,0).toFixed(0)} left for ${cat.category} this month.`,
                actionText:'View Budget',
                actionHref:'/budget'
            });
            break;
        }
    }

    // 2. Overall monthly budget status
    if(totalBudget>0){
        const usedPct=(totalExpense/totalBudget)*100;
        if(usedPct>=100){
            mood='alert';
            statusLabel='Over Budget';
            insights.push({
                id:'total-over',
                mood:'alert',
                title:'Monthly Budget Exceeded',
                message:`You've spent ₹${totalExpense.toFixed(0)} against your ₹${totalBudget.toFixed(0)} monthly budget (${usedPct.toFixed(0)}%).`,
                tip:'Check your top spending categories in Reports to see where you can trim next month.',
                actionText:'View Reports',
                actionHref:'/reports'
            });
        }else if(usedPct>=80){
            if(mood==='happy'){ mood='cautious'; statusLabel='Near Limit'; }
            insights.push({
                id:'total-near',
                mood:'cautious',
                title:'Approaching Monthly Limit',
                message:`You've used ${usedPct.toFixed(0)}% of your monthly budget. ₹${(totalBudget-totalExpense).toFixed(0)} remains.`,
                tip:'Stick to essential spending for the remaining days of the month.',
                actionText:'Manage Budget',
                actionHref:'/budget'
            });
        }else if(totalExpense>0){
            insights.push({
                id:'total-ok',
                mood:'celebrating',
                title:'Within Budget!',
                message:`Nice discipline! You've used only ${usedPct.toFixed(0)}% of your ₹${totalBudget.toFixed(0)} monthly budget with ₹${(totalBudget-totalExpense).toFixed(0)} remaining.`,
                tip:'Keep channeling unspent budget toward your savings.',
                actionText:'Budget Details',
                actionHref:'/budget'
            });
        }
    }

    // 3. Previous month comparison
    if(prevTotalExpense>0 && totalExpense>0){
        const diff=totalExpense-prevTotalExpense;
        const pct=Math.abs((diff/prevTotalExpense)*100);
        if(diff<0){
            if(mood==='happy') mood='celebrating';
            insights.push({
                id:'mom-lower',
                mood:'celebrating',
                title:'Spending Down vs Last Month',
                message:`You're doing great! Your expenses are ₹${Math.abs(diff).toFixed(0)} (${pct.toFixed(0)}%) lower than last month.`,
                tip:'Consider moving the extra cash into a savings or investment category.',
                actionText:'Compare in Reports',
                actionHref:'/reports'
            });
        }else if(pct>=15){
            if(mood==='happy'){ mood='cautious'; statusLabel='Higher Spending'; }
            insights.push({
                id:'mom-higher',
                mood:'cautious',
                title:'Spending Up vs Last Month',
                message:`Your expenses are ${pct.toFixed(0)}% higher than last month (₹${totalExpense.toFixed(0)} vs ₹${prevTotalExpense.toFixed(0)}).`,
                tip:'Review recent transactions below to spot any one-off or avoidable costs.',
                actionText:'Inspect Expenses',
                actionHref:'/expenses'
            });
        }
    }

    // 4. Category increase compared to previous month
    let topSpike=null;
    for(const [cat,amt] of Object.entries(categoryMap)){
        const prevAmt=prevCategoryMap[cat]||0;
        if(prevAmt>0 && amt>prevAmt){
            const incPct=((amt-prevAmt)/prevAmt)*100;
            if(incPct>=20 && (!topSpike || (amt-prevAmt)>topSpike.diff)){
                topSpike={cat,incPct,diff:amt-prevAmt,amt,prevAmt};
            }
        }
    }
    if(topSpike){
        insights.push({
            id:`spike-${topSpike.cat}`,
            mood:'cautious',
            title:`${topSpike.cat} Spending Increased`,
            message:`Your ${topSpike.cat.toLowerCase()} expenses have increased by ${topSpike.incPct.toFixed(0)}% compared to last month (₹${topSpike.amt.toFixed(0)} vs ₹${topSpike.prevAmt.toFixed(0)}). Consider reviewing them.`,
            tip:`Try setting a dedicated ${topSpike.cat} cap on the Budget page.`,
            actionText:'Set Category Cap',
            actionHref:'/budget'
        });
    }

    // 5. Savings / Cashflow message
    const savings=totalIncome-totalExpense;
    if(totalIncome>0 && savings>0){
        const savingsPct=(savings/totalIncome)*100;
        if(mood==='happy'){ mood='celebrating'; statusLabel='Saving Strong'; }
        insights.push({
            id:'savings-positive',
            mood:'celebrating',
            title:'Great Monthly Savings!',
            message:`You saved ₹${savings.toLocaleString('en-IN',{maximumFractionDigits:0})} this month (${savingsPct.toFixed(1)}% of your income). Keep it up!`,
            tip:savingsPct>=20?'Awesome 20%+ savings rate — right on target!':'Aiming for 20%+ of income saved is a great milestone.',
            actionText:'View Reports',
            actionHref:'/reports'
        });
    }else if(savings<0){
        mood='alert';
        statusLabel='Deficit Alert';
        insights.push({
            id:'savings-negative',
            mood:'alert',
            title:'Spending Exceeds Income',
            message:`Your expenses exceed your recorded income by ₹${Math.abs(savings).toFixed(0)} in ${monthLabel}.`,
            tip:'Verify all income sources are logged or trim discretionary expenses.',
            actionText:'Log Income',
            actionHref:'/income'
        });
    }

    // 6. Prediction warning if projected to exceed budget
    if(predictions && predictions.hasEnoughData && predictions.likelyToExceedBudget){
        if(mood==='happy'){ mood='cautious'; statusLabel='Pace Warning'; }
        insights.push({
            id:'pred-overrun',
            mood:'cautious',
            title:'Projected Budget Overrun',
            message:`At your current pace, estimated month-end expenses (₹${predictions.estimatedExpenses.toFixed(0)}) could exceed your budget by ₹${predictions.projectedOverrun.toFixed(0)}.`,
            tip:'Slowing daily spending slightly now will keep you within your target.',
            actionText:'Adjust Spending',
            actionHref:'/expenses'
        });
    }

    if(insights.length===0){
        insights.push({
            id:'steady-tracking',
            mood:'happy',
            title:`Steady Progress in ${monthLabel}`,
            message:`You've logged ${transactionCount} transaction${transactionCount>1?'s':''} in ${monthLabel}. Keep tracking consistently to unlock deeper comparisons!`,
            tip:'Set a monthly budget to see live progress bars and alerts here.',
            actionText:'Set Budget',
            actionHref:'/budget'
        });
    }

    return {
        name:'Pilot',
        mood,
        statusLabel,
        insights
    };
}

app.post('/api/dashboard',requireLogin,async(req,res)=>{
    const userid=req.session.user_id;
    const now=new Date();
    const clientDateStr=isValidDateString(req.body.clientDate)?req.body.clientDate:`${now.getFullYear()}-${pad2(now.getMonth()+1)}-${pad2(now.getDate())}`;
    const [todayYear,todayMonth,todayDay]=clientDateStr.split('-').map(Number);

    const parsedMonth=Number(req.body.month);
    const parsedYear=Number(req.body.year);
    const month=(Number.isInteger(parsedMonth) && parsedMonth>=1 && parsedMonth<=12)?parsedMonth:todayMonth;
    const year=(Number.isInteger(parsedYear) && parsedYear>=2000 && parsedYear<=2100)?parsedYear:todayYear;

    const {startDate,nextStartDate,prevYear,prevMonth,prevStartDate,prevNextStartDate,daysInMonth}=getMonthBounds(year,month);

    try{
        const [incomeRows]=await db.promise().query(
            "SELECT income_id AS id, income_title AS title, amount, category, payment_method AS paymentMethod, DATE_FORMAT(income_date,'%Y-%m-%d') AS txDate, description FROM income WHERE user_id=? AND income_date>=? AND income_date<? ORDER BY income_date DESC, income_id DESC",
            [userid,startDate,nextStartDate]
        );
        const [expenseRows]=await db.promise().query(
            "SELECT expense_id AS id, expense_title AS title, amount, category, payment_method AS paymentMethod, DATE_FORMAT(expense_date,'%Y-%m-%d') AS txDate, description FROM expenses WHERE user_id=? AND expense_date>=? AND expense_date<? ORDER BY expense_date DESC, expense_id DESC",
            [userid,startDate,nextStartDate]
        );
        const [[prevIncomeRow]]=await db.promise().query(
            "SELECT COALESCE(SUM(amount),0) AS total FROM income WHERE user_id=? AND income_date>=? AND income_date<?",
            [userid,prevStartDate,prevNextStartDate]
        );
        const [prevExpenseRows]=await db.promise().query(
            "SELECT category, COALESCE(SUM(amount),0) AS total FROM expenses WHERE user_id=? AND expense_date>=? AND expense_date<? GROUP BY category",
            [userid,prevStartDate,prevNextStartDate]
        );
        const [budgetRows]=await db.promise().query(
            "SELECT category, amount FROM budget WHERE user_id=? AND month=? AND year=?",
            [userid,month,year]
        );
        const histStartYear=month<=6?year-1:year;
        const histStartMonth=month<=6?month+6:month-6;
        const histStartDate=`${histStartYear}-${pad2(histStartMonth)}-01`;
        const [historicalMonths]=await db.promise().query(
            "SELECT YEAR(expense_date) AS yr, MONTH(expense_date) AS mo, COALESCE(SUM(amount),0) AS total FROM expenses WHERE user_id=? AND expense_date>=? AND expense_date<? GROUP BY YEAR(expense_date), MONTH(expense_date)",
            [userid,histStartDate,startDate]
        );

        const totalIncome=incomeRows.reduce((s,r)=>s+Number(r.amount),0);
        const totalExpense=expenseRows.reduce((s,r)=>s+Number(r.amount),0);
        const monthlySavings=totalIncome-totalExpense;
        const savingsPercentage=totalIncome>0?((monthlySavings/totalIncome)*100):0;

        let totalBudget=0;
        const categoryBudgetList=[];
        for(const b of budgetRows){
            if(b.category==='Total'){
                totalBudget=Number(b.amount)||0;
            }else{
                categoryBudgetList.push({category:b.category,budget:Number(b.amount)||0});
            }
        }

        const categoryMap={};
        for(const e of expenseRows){
            categoryMap[e.category]=(categoryMap[e.category]||0)+Number(e.amount);
        }
        const prevCategoryMap={};
        let prevTotalExpense=0;
        for(const p of prevExpenseRows){
            const val=Number(p.total)||0;
            prevCategoryMap[p.category]=val;
            prevTotalExpense+=val;
        }
        const prevTotalIncome=Number(prevIncomeRow.total)||0;

        const categoryBreakdown=Object.entries(categoryMap)
            .map(([category,total])=>({category,total:Number(total.toFixed(2))}))
            .sort((a,b)=>b.total-a.total);

        const dailyExpenseMap={};
        const dailyIncomeMap={};
        for(const e of expenseRows){
            const day=Number(e.txDate.split('-')[2]);
            dailyExpenseMap[day]=(dailyExpenseMap[day]||0)+Number(e.amount);
        }
        for(const inc of incomeRows){
            const day=Number(inc.txDate.split('-')[2]);
            dailyIncomeMap[day]=(dailyIncomeMap[day]||0)+Number(inc.amount);
        }
        const dailyTrend=[];
        for(let d=1;d<=daysInMonth;d++){
            dailyTrend.push({
                day:d,
                date:`${year}-${pad2(month)}-${pad2(d)}`,
                expense:Number((dailyExpenseMap[d]||0).toFixed(2)),
                income:Number((dailyIncomeMap[d]||0).toFixed(2))
            });
        }

        const recentTransactions=[
            ...incomeRows.map(r=>({
                id:r.id,
                type:'income',
                title:r.title,
                category:r.category,
                paymentMethod:r.paymentMethod,
                date:r.txDate,
                amount:Number(r.amount),
                description:r.description||''
            })),
            ...expenseRows.map(r=>({
                id:r.id,
                type:'expense',
                title:r.title,
                category:r.category,
                paymentMethod:r.paymentMethod,
                date:r.txDate,
                amount:Number(r.amount),
                description:r.description||''
            }))
        ].sort((a,b)=>{
            if(b.date!==a.date) return b.date.localeCompare(a.date);
            return b.id-a.id;
        }).slice(0,8);

        const categoryProgress=categoryBudgetList.map(cb=>{
            const spent=Number((categoryMap[cb.category]||0).toFixed(2));
            const remaining=Number((cb.budget-spent).toFixed(2));
            const percentage=cb.budget>0?Number(((spent/cb.budget)*100).toFixed(1)):0;
            return {
                category:cb.category,
                budget:Number(cb.budget.toFixed(2)),
                spent,
                remaining,
                percentage
            };
        }).sort((a,b)=>b.percentage-a.percentage);

        const remainingBudget=totalBudget>0?Number((totalBudget-totalExpense).toFixed(2)):null;
        const budgetUsedPercentage=totalBudget>0?Number(((totalExpense/totalBudget)*100).toFixed(1)):0;

        const predictions=buildPredictions({
            year,month,todayYear,todayMonth,todayDay,daysInMonth,
            totalIncome,totalExpense,expenseCount:expenseRows.length,
            totalBudget,historicalMonths
        });

        const monthLabel=formatMonthLabel(year,month);
        const previousLabel=formatMonthLabel(prevYear,prevMonth);

        const companion=buildCompanionInsights({
            monthLabel,
            totalIncome,
            totalExpense,
            prevTotalExpense,
            totalBudget,
            budgetCategories:categoryProgress,
            categoryMap,
            prevCategoryMap,
            transactionCount:incomeRows.length+expenseRows.length,
            predictions
        });

        return res.json({
            success:true,
            totalIncome:Number(totalIncome.toFixed(2)),
            totalExpense:Number(totalExpense.toFixed(2)),
            currentBalance:Number(monthlySavings.toFixed(2)),
            totalSavings:Number(Math.max(monthlySavings,0).toFixed(2)),
            period:{
                month,
                year,
                monthPadded:pad2(month),
                label:monthLabel,
                previousLabel,
                daysInMonth
            },
            summary:{
                totalIncome:Number(totalIncome.toFixed(2)),
                totalExpense:Number(totalExpense.toFixed(2)),
                monthlySavings:Number(monthlySavings.toFixed(2)),
                savingsPercentage:Number(savingsPercentage.toFixed(1)),
                totalBudget:Number(totalBudget.toFixed(2)),
                remainingBudget,
                budgetUsedPercentage,
                incomeCount:incomeRows.length,
                expenseCount:expenseRows.length,
                transactionCount:incomeRows.length+expenseRows.length
            },
            budgetProgress:{
                hasTotalBudget:totalBudget>0,
                totalBudget:Number(totalBudget.toFixed(2)),
                spent:Number(totalExpense.toFixed(2)),
                remaining:remainingBudget,
                percentage:budgetUsedPercentage,
                categories:categoryProgress
            },
            charts:{
                incomeVsExpense:{
                    income:Number(totalIncome.toFixed(2)),
                    expense:Number(totalExpense.toFixed(2))
                },
                categoryBreakdown,
                dailyTrend,
                monthComparison:{
                    currentLabel:monthLabel,
                    previousLabel,
                    currentIncome:Number(totalIncome.toFixed(2)),
                    currentExpense:Number(totalExpense.toFixed(2)),
                    currentSavings:Number(monthlySavings.toFixed(2)),
                    previousIncome:Number(prevTotalIncome.toFixed(2)),
                    previousExpense:Number(prevTotalExpense.toFixed(2)),
                    previousSavings:Number((prevTotalIncome-prevTotalExpense).toFixed(2))
                }
            },
            recentTransactions,
            predictions,
            companion
        });
    }catch(err){
        console.log(err);
        return res.status(500).json({
            success:false,
            message:'Server Error'
        });
    }
});

app.post('/api/profile',requireLogin,async(req,res)=>{
   if(!req.session.user_id){
    return res.status(401).json({
        success:false,
        message:'Please Login First'
    });
}
    res.json({
        success:true,
        username:req.session.username,
        email:req.session.email,
        userid:req.session.user_id,
    });
   
});

app.post('/api/existing',requireLogin,async(req,res)=>{
    const newemail=typeof req.body.newemail==='string'?req.body.newemail.trim():'';
    if(!newemail || !emailPattern.test(newemail)){
        return res.status(400).json({
            success:false,
            message:'Enter Valid Email Address.'
        });
    }
    try{
        const[exist]=await db.promise().query(
            "SELECT user_id FROM users WHERE email=? AND user_id!=?",
            [newemail,req.session.user_id]
        );
        if(exist.length==0){
            return res.json({
                success:true,
            })
        }
        if(exist.length>0){
            return res.json({
                success:false,
                message:'Email Already exists'
            })
        }
    }catch(err){
        return res.status(500).json({
            success:false,
            message:'Server Error. Try Again'
        })
    }
})

app.post('/api/emailChange',requireLogin,async (req, res) => {
    const newemail=typeof req.body.newemail==='string'?req.body.newemail.trim():'';
    const userid=req.session.user_id;
    if(!newemail || !emailPattern.test(newemail)){
        return res.status(400).json({
            success:false,
            message:'Enter Valid Email Address.'
        });
    }
    try {
        const[exist]=await db.promise().query(
            "SELECT user_id FROM users WHERE email=? AND user_id!=?",
            [newemail,userid]
        );
        if(exist.length>0){
            return res.json({
                success:false,
                message:'Email Already exists'
            });
        }
        await db.promise().query(
            "UPDATE users SET email=? WHERE user_id=?",
            [newemail, userid]
        );
        req.session.email = newemail;
        return res.json({
            success: true,
            message: 'Successfully Updated.'
        });
    } catch (err) {
       return res.status(500).json({
            success: false,
            message: 'Server Error. Try Again.'
        });

    }

});

app.post('/api/username',requireLogin,async(req,res)=>{
   const newusername=typeof req.body.newusername==='string'?req.body.newusername.trim():'';
   const userid=req.session.user_id;
   if(!newusername || newusername.length<3){
    return res.status(400).json({
        success:false,
        message:'Username must be at least 3 characters long.'
    });
   }
   try{
    await db.promise().query(
        "UPDATE users SET username=? WHERE user_id=?",
        [newusername,userid]
    );
    req.session.username=newusername;
    return res.json({
        success:true,
        message:'Successfully Updated'
    });
   }catch(err){
      return res.status(500).json({
            success: false,
            message: 'Server Error. Try Again.'
        });
   }
});

app.post('/api/delete',requireLogin,async(req,res)=>{
    const password=typeof req.body.password==='string'?req.body.password:'';
    const userid=req.session.user_id;
    if(!password){
        return res.status(400).json({
            success:false,
            message:'Enter Password'
        });
    }
    let conn;
    try{
       const[existing]=await db.promise().query(
        "SELECT * from users WHERE user_id=?",
        [userid]
    );
     if(existing.length === 0){
      return res.json({
        success:false,
        message:"Account not found"
     });
    }
     const user=existing[0];
     const match=await bcrypt.compare(password,user.password);
    if(!match){
        return res.json({
            success:false,
            message:'Incorrect Password. Enter Correct Password.'
        });
    }
    conn=await db.promise().getConnection();
    await conn.beginTransaction();
    await conn.query("DELETE FROM expenses WHERE user_id=?",[userid]);
    await conn.query("DELETE FROM income WHERE user_id=?",[userid]);
    await conn.query("DELETE FROM budget WHERE user_id=?",[userid]);
    await conn.query("DELETE FROM users WHERE user_id=?",[userid]);
    await conn.commit();
    conn.release();
    conn=null;
    req.session.destroy(err=>{
        if(err){
            return res.status(500).json({
                success:false,
                message:'Unable to logout.'
            });
        }
        res.clearCookie('connect.sid');
        return res.json({
            success:true,
            message:'Account Deleted'
        })
    })
    }catch(err){
       if(conn){
        try{ await conn.rollback(); }catch(e){}
        conn.release();
       }
       console.log(err);
       return res.status(500).json({
        success:false,
        message:"Server Error"
       });
    }
})
app.post('/api/addexpense',requireLogin,async(req,res)=>{
    const expensetitle=typeof req.body.expensetitle==='string'?req.body.expensetitle.trim():'';
    const amountNum=Number(req.body.expenseamount);
    const expensecategory=typeof req.body.expensecategory==='string'?req.body.expensecategory.trim():'';
    const paymentmethod=typeof req.body.paymentmethod==='string'?req.body.paymentmethod.trim():'';
    const date=req.body.date;
    const description=typeof req.body.description==='string'?req.body.description.trim():'';
    const userid=req.session.user_id;
    if(!expensetitle || !Number.isFinite(amountNum) || amountNum<=0 || !expensecategory || expensecategory==='select' || !paymentmethod || paymentmethod==='select' || !isValidDateString(date)){
        return res.status(400).json({
            success:false,
            message:'Please provide valid expense details.'
        });
    }
    try{
        await db.promise().query(
           "INSERT INTO expenses(user_id,expense_title,amount,category,payment_method,expense_date,description) VALUES (?,?,?,?,?,?,?)",
           [userid,expensetitle,amountNum,expensecategory,paymentmethod,date,description]
        );
        return res.json({
         success:true,
         message:'Expense Inserted Successfully'
        })
    }catch(err){
        console.log(err);
         return res.status(500).json({
            success:false,
            message:"Server Error"
         })
    }
})
app.post('/api/todayexpense',requireLogin,async(req,res)=>{
    const{todaydate}=req.body;
    const userid=req.session.user_id;
    try{
        const[expense]=await db.promise().query(
            "SELECT * FROM expenses WHERE expense_date = ? AND user_id = ?",
            [todaydate,userid]
        );
        return res.json({
            success:true,
            expense:expense
        })
    }catch(err){
        console.log(err);
        return res.status(500).json({
            success:false
        })
    }
})
app.post('/api/monthexpense', requireLogin,async(req,res)=>{
    const{todaydate}=req.body;
    const userid=req.session.user_id;
    try{
       const[expense]=await db.promise().query(
        "SELECT * FROM expenses WHERE MONTH(expense_date)=MONTH(?) AND YEAR(expense_date)=YEAR(?) AND user_id=?",
        [todaydate,todaydate,userid]
       );
       return res.json({
        success:true,
        expense:expense
       })
    }catch(err){
       console.log(err);
       return res.status(500).json({
        success:false
       })
    }
});
app.post('/api/largestexpense',requireLogin,async(req,res)=>{
    const{todaydate}=req.body;
    const userid=req.session.user_id;
    try{
      const[largest]=await db.promise().query(
        "SELECT expense_title,amount FROM expenses WHERE MONTH(expense_date)=MONTH(?) AND YEAR(expense_date)=YEAR(?) AND user_id=? ORDER BY amount DESC LIMIT 1",
        [todaydate,todaydate,userid]
      );
      return res.json({
        success:true,
        largest:largest
      })
    }catch(err){
      console.log(err);
      return res.status(500).json({
        success:false
      })
    }
})
app.post('/api/topcategory',requireLogin,async(req,res)=>{
    const{todaydate}=req.body;
    const userid=req.session.user_id;
    try{
        const[highest]=await db.promise().query(
            "SELECT category, SUM(amount) AS total FROM expenses WHERE user_id=? AND MONTH(expense_date)=MONTH(?) AND YEAR(expense_date)=YEAR(?) GROUP BY category ORDER BY total DESC LIMIT 1",
            [userid,todaydate,todaydate]
        );
        return res.json({
            success:true,
            highest:highest
        })
    }catch(err){
        console.log(err);
        return res.status(500).json({
            success:false
        })
    }
});
app.post('/api/search',requireLogin,async(req,res)=>{
    const{month,year,searchpaymentmethod,searchcategory,sort}=req.body;
    const userid=req.session.user_id;
  
    try{
     let query=`SELECT expense_id, expense_title, amount, category, payment_method, DATE_FORMAT(expense_date, '%Y-%m-%d') AS expense_date, description  FROM expenses WHERE user_id=?`;
     let params=[userid];
     if(month){
        query+=" AND MONTH(expense_date)=?";
        params.push(month);
     }
     if(year){
        query+=" AND YEAR(expense_date)=?";
        params.push(year);
     }
     if(searchpaymentmethod){
        query+=" AND payment_method=?";
        params.push(searchpaymentmethod);
     }
     if(searchcategory){
        query+=" AND category=?";
        params.push(searchcategory);
     }
     if(sort==="new"){
       query+=" ORDER BY expenses.expense_date DESC, expenses.expense_id DESC";
     }else if(sort==="old"){
        query+=" ORDER BY expenses.expense_date ASC, expenses.expense_id ASC";
     }else if(sort==="high"){
        query+=" ORDER BY amount DESC";
     }else if(sort==="low"){
        query+=" ORDER BY amount ASC";
     }else{
        query+=" ORDER BY expenses.expense_date DESC, expenses.expense_id DESC";
     }
     const[rows]=await db.promise().query(query,params);
     if(rows.length===0){
        return res.json({
            success:false,
            message:'No records exists'
        });
     }
     return res.json({
        success:true,
        rows:rows
     })
    }catch(err){
        console.log(err);
        return res.status(500).json({
            success:false
        })
    }
})
app.post('/api/expenseDelete',requireLogin,async(req,res)=>{
    const{expenseId}=req.body;
    const userid=req.session.user_id;
    if(!expenseId){
        return res.status(400).json({
            success:false,
            message:'Invalid Expense ID'
        });
    }
    try{
       const[result]=await db.promise().query(
        "DELETE FROM expenses WHERE expense_id=? AND user_id=?",
        [expenseId,userid]
       );
       if(result.affectedRows===0){
        return res.status(404).json({
            success:false,
            message:'Expense not found'
        });
       }
       return res.json({
        success:true,
        message:"Deleted Successfully"
       })
    }catch(err){
        console.log(err);
        return res.status(500).json({
            success:false,
            message:'Server Error'
        })
    }
});
app.post('/api/editExpense',requireLogin,async(req,res)=>{
    const{expenseId,editexpenseamount,editexpensetitle,editexpensecategory,editexpensepaymentmethod,editexpensedate,editexpensedescription}=req.body;
    const userid=req.session.user_id;
    const title=typeof editexpensetitle==='string'?editexpensetitle.trim():'';
    const amountNum=Number(editexpenseamount);
    const category=typeof editexpensecategory==='string'?editexpensecategory.trim():'';
    const paymentMethod=typeof editexpensepaymentmethod==='string'?editexpensepaymentmethod.trim():'';
    const description=typeof editexpensedescription==='string'?editexpensedescription.trim():'';
    if(!expenseId || !title || !Number.isFinite(amountNum) || amountNum<=0 || !category || !paymentMethod || !isValidDateString(editexpensedate)){
        return res.status(400).json({
            success:false,
            message:'Please provide valid expense details.'
        });
    }
    try{
       const[result]=await db.promise().query(
        "UPDATE expenses SET expense_title = ? , amount = ?, category = ?,payment_method = ?,expense_date=?,description = ? WHERE expense_id = ? AND user_id=? ",
        [title,amountNum,category,paymentMethod,editexpensedate,description,expenseId,userid]
       );
       if(result.affectedRows===0){
        return res.status(404).json({
            success:false,
            message:'Expense not found'
        });
       }
       return res.json({
        success:true,
        message:"Edited Successfully"
       });
    }catch(err){
        console.log(err);
        return res.status(500).json({
            success:false,
            message:'Server Error'
        })
    }
});
app.post('/api/addincome',requireLogin,async(req,res)=>{
    const incometitle=typeof req.body.incometitle==='string'?req.body.incometitle.trim():'';
    const amountNum=Number(req.body.incomeamount);
    const incomecategory=typeof req.body.incomecategory==='string'?req.body.incomecategory.trim():'';
    const paymentmethod=typeof req.body.paymentmethod==='string'?req.body.paymentmethod.trim():'';
    const date=req.body.date;
    const description=typeof req.body.description==='string'?req.body.description.trim():'';
    const userid=req.session.user_id;
    if(!incometitle || !Number.isFinite(amountNum) || amountNum<=0 || !incomecategory || incomecategory==='select' || !paymentmethod || paymentmethod==='select' || !isValidDateString(date)){
        return res.status(400).json({
            success:false,
            message:'Please provide valid income details.'
        });
    }
    try{
        await db.promise().query(
           "INSERT INTO income(user_id,income_title,amount,category,payment_method,income_date,description) VALUES (?,?,?,?,?,?,?)",
           [userid,incometitle,amountNum,incomecategory,paymentmethod,date,description]
        );
        return res.json({
         success:true,
         message:'Income Inserted Successfully'
        })
    }catch(err){
        console.log(err);
         return res.status(500).json({
            success:false,
            message:"Server Error"
         })
    }
});
app.post('/api/todayincome',requireLogin,async(req,res)=>{
    const{todaydate}=req.body;
    const userid=req.session.user_id;
    try{
        const[income]=await db.promise().query(
            "SELECT * FROM income WHERE income_date = ? AND user_id = ?",
            [todaydate,userid]
        );
        return res.json({
            success:true,
            income:income
        })
    }catch(err){
        console.log(err);
        return res.status(500).json({
            success:false
        })
    }
});
app.post('/api/monthincome', requireLogin,async(req,res)=>{
    const{todaydate}=req.body;
    const userid=req.session.user_id;
    try{
       const[income]=await db.promise().query(
        "SELECT * FROM income WHERE MONTH(income_date)=MONTH(?) AND YEAR(income_date)=YEAR(?) AND user_id=?",
        [todaydate,todaydate,userid]
       );
       return res.json({
        success:true,
        income:income
       })
    }catch(err){
       console.log(err);
       return res.status(500).json({
        success:false
       })
    }
});
app.post('/api/largestincome',requireLogin,async(req,res)=>{
    const{todaydate}=req.body;
    const userid=req.session.user_id;
    try{
      const[largest]=await db.promise().query(
        "SELECT income_title,amount FROM income WHERE MONTH(income_date)=MONTH(?) AND YEAR(income_date)=YEAR(?) AND user_id=? ORDER BY amount DESC LIMIT 1",
        [todaydate,todaydate,userid]
      );
      return res.json({
        success:true,
        largest:largest
      })
    }catch(err){
      console.log(err);
      return res.status(500).json({
        success:false
      })
    }
})
app.post('/api/incometopcategory',requireLogin,async(req,res)=>{
    const{todaydate}=req.body;
    const userid=req.session.user_id;
    try{
        const[highest]=await db.promise().query(
            "SELECT category, SUM(amount) AS total FROM income WHERE user_id=? AND MONTH(income_date)=MONTH(?) AND YEAR(income_date)=YEAR(?) GROUP BY category ORDER BY total DESC LIMIT 1",
            [userid,todaydate,todaydate]
        );
        return res.json({
            success:true,
            highest:highest
        })
    }catch(err){
        console.log(err);
        return res.status(500).json({
            success:false
        })
    }
});
app.post('/api/searchincome',requireLogin,async(req,res)=>{
    const{month,year,searchpaymentmethod,searchcategory,sort}=req.body;
    const userid=req.session.user_id;
  
    try{
     let query=`SELECT income_id, income_title, amount, category, payment_method, DATE_FORMAT(income_date, '%Y-%m-%d') AS income_date, description  FROM income WHERE user_id=?`;
     let params=[userid];
     if(month){
        query+=" AND MONTH(income_date)=?";
        params.push(month);
     }
     if(year){
        query+=" AND YEAR(income_date)=?";
        params.push(year);
     }
     if(searchpaymentmethod){
        query+=" AND payment_method=?";
        params.push(searchpaymentmethod);
     }
     if(searchcategory){
        query+=" AND category=?";
        params.push(searchcategory);
     }
     if(sort==="new"){
       query+=" ORDER BY income.income_date DESC, income.income_id DESC";
     }else if(sort==="old"){
        query+=" ORDER BY income.income_date ASC, income.income_id ASC";
     }else if(sort==="high"){
        query+=" ORDER BY amount DESC";
     }else if(sort==="low"){
        query+=" ORDER BY amount ASC";
     }else{
        query+=" ORDER BY income.income_date DESC, income.income_id DESC";
     }
     const[rows]=await db.promise().query(query,params);
     if(rows.length===0){
        return res.json({
            success:false,
            message:'No records exists'
        });
     }
     return res.json({
        success:true,
        rows:rows
     })
    }catch(err){
        console.log(err);
        return res.status(500).json({
            success:false
        })
    }
})
app.post('/api/incomeDelete',requireLogin,async(req,res)=>{
    const{incomeId}=req.body;
    const userid=req.session.user_id;
    if(!incomeId){
        return res.status(400).json({
            success:false,
            message:'Invalid Income ID'
        });
    }
    try{
       const[result]=await db.promise().query(
        "DELETE FROM income WHERE income_id=? AND user_id=?",
        [incomeId,userid]
       );
       if(result.affectedRows===0){
        return res.status(404).json({
            success:false,
            message:'Income not found'
        });
       }
       return res.json({
        success:true,
        message:"Deleted Successfully"
       })
    }catch(err){
        console.log(err);
        return res.status(500).json({
            success:false,
            message:'Server Error'
        })
    }
});
app.post('/api/editIncome',requireLogin,async(req,res)=>{
    const{incomeId,editincomeamount,editincometitle,editincomecategory,editincomepaymentmethod,editincomedate,editincomedescription}=req.body;
    const userid=req.session.user_id;
    const title=typeof editincometitle==='string'?editincometitle.trim():'';
    const amountNum=Number(editincomeamount);
    const category=typeof editincomecategory==='string'?editincomecategory.trim():'';
    const paymentMethod=typeof editincomepaymentmethod==='string'?editincomepaymentmethod.trim():'';
    const description=typeof editincomedescription==='string'?editincomedescription.trim():'';
    if(!incomeId || !title || !Number.isFinite(amountNum) || amountNum<=0 || !category || !paymentMethod || !isValidDateString(editincomedate)){
        return res.status(400).json({
            success:false,
            message:'Please provide valid income details.'
        });
    }
    try{
       const[result]=await db.promise().query(
        "UPDATE income SET income_title = ? , amount = ?, category = ?,payment_method = ?,income_date=?,description = ? WHERE income_id = ? AND user_id=? ",
        [title,amountNum,category,paymentMethod,editincomedate,description,incomeId,userid]
       );
       if(result.affectedRows===0){
        return res.status(404).json({
            success:false,
            message:'Income not found'
        });
       }
       return res.json({
        success:true,
        message:"Edited Successfully"
       });
    }catch(err){
        console.log(err);
        return res.status(500).json({
            success:false,
            message:'Server Error'
        })
    }
});
app.post('/api/totalbudget',requireLogin,async(req,res)=>{
    const{month,year,budget}=req.body;
    const userid=req.session.user_id;
    try{
        const newTotal=Number(budget);
        if(!month||!year||budget===''||budget===null||budget===undefined||!Number.isFinite(newTotal)||newTotal<=0){
            return res.json({
                success:false,
                message:'Enter a valid Total Budget'
            });
        }
        const[allocatedRows]=await db.promise().query("SELECT COALESCE(SUM(amount),0) AS allocated FROM budget WHERE user_id=? AND month=? AND year=? AND category!='Total'",
            [userid,month,year]
        )
        const allocated=Number(allocatedRows[0].allocated);
        if(newTotal<allocated){
            return res.json({
                success:false,
                message:`Total Budget cannot be less than allocated amount of ₹${allocated}`
            })
        }
        const[exist]=await db.promise().query("SELECT * FROM budget WHERE month = ? AND year = ? AND category='Total' AND user_id=?",
            [month,year,userid]
        )
        if(exist.length>0){
            await db.promise().query(
                "UPDATE budget SET amount=? WHERE user_id=? AND month=? AND year=? AND category='Total' ",
                [newTotal,userid,month,year]
            )
            return res.json({
                success:true,
                message:'Total Month Budget Updated Successfully'
            });
        }
        await db.promise().query(
            "INSERT INTO budget (user_id, month, year, amount, category) VALUES (?,?,?,?,'Total')",
            [userid,month,year,newTotal]
        );
        return res.json({
           success:true,
           message:'Budget for the Month added Successfully'
        });
    }catch(err){
        console.log(err);
        return res.status(500).json({
         success:false,
         message:'Server Error'
        })
    }
});
app.post('/api/categorybudget',requireLogin,async(req,res)=>{
    const{category,budget,month,year}=req.body;
    const userid=req.session.user_id;
    try{
     const categorybudget=Number(budget);
     if(!month||!year||!category||budget === ''||budget===null||budget===undefined||!Number.isFinite(categorybudget)||categorybudget<0){
        return res.json({
            success:false,
            message:'Enter a valid budget'
        });
     }
     const [totalRows]=await db.promise().query("SELECT amount FROM budget WHERE user_id=? AND month=? AND year=? AND category='Total'",
        [userid,month,year]
     );
     if(totalRows.length==0){
        return res.json({
            success:false,
            message:'Set Total Budget first.'
        })
     }
     const totalBudget=Number(totalRows[0].amount);
     const[allocatedRows]=await db.promise().query("SELECT COALESCE(SUM(amount),0) AS allocated FROM budget WHERE user_id=? AND month=? AND year=? AND category!='Total' AND category!=?",
        [userid,month,year,category]
     );
     const otherAllocated=Number(allocatedRows[0].allocated);
     const newAllocated=otherAllocated+categorybudget;
     if(newAllocated>totalBudget){
        return res.json({
            success:false,
            message:`Category Budget cannot exceed Total Budget of ₹${totalBudget}`
        })
     }
     const[exist]=await db.promise().query(
        "SELECT * FROM budget WHERE user_id=? AND month=? AND year=? AND category=?",
        [userid,month,year,category]
     )
     if(exist.length>0){
        await db.promise().query(
            "UPDATE budget SET amount=? WHERE user_id=? AND month=? AND year=? AND category=?",
            [categorybudget,userid,month,year,category]
        );
     }else{
        await db.promise().query(
            "INSERT INTO budget(user_id,month,year,amount,category) VALUES (?,?,?,?,?)",
            [userid,month,year,categorybudget,category]
        )
     }
     return res.json({
        success:true,
        message:`${category} budget saved successfully`
     })
    }catch(err){
        console.log(err);
        return res.status(500).json({
            success:false,
            message:'Server Error'
        })
    }
})
app.post('/api/budgetmonth',requireLogin,async (req,res)=>{
 const{month,year}=req.body;
 const userid=req.session.user_id;
 try{
    const[budget]=await db.promise().query("SELECT * FROM budget WHERE month=? AND year=? AND user_id=?",[month,year,userid]);
    if(budget.length>0){
        return res.json({
            success:true,
            budget:budget
        })
    }
    return res.json({
        success:false,
        message:'Budget not set'
    })
 }catch(err){
   console.log(err);
   return res.status(500).json({
    success:false,
    message:'Server Error'
   })
 }
})
app.post('/api/expensecategory',requireLogin,async(req,res)=>{
    const{month,year}=req.body;
    const user_id=req.session.user_id;
    try{
        const[expense]=await db.promise().query("SELECT category, SUM(amount) AS total FROM expenses WHERE user_id = ? AND MONTH(expense_date) = ? AND YEAR(expense_date) = ? GROUP BY category",[user_id,month,year]);
            return res.json({
                success:true,
                expense:expense
            })
    }catch(err){
        return res.status(500).json({
            success:false,
        })
    }
})
app.post('/api/reportincome', requireLogin,async(req,res)=>{
    const{month,year}=req.body;
    const userid=req.session.user_id;
    try{
       const[income]=await db.promise().query(
        "SELECT * FROM income WHERE MONTH(income_date)=? AND YEAR(income_date)=? AND user_id=?",
        [month,year,userid]
       );
       return res.json({
        success:true,
        income:income
       })
    }catch(err){
       console.log(err);
       return res.status(500).json({
        success:false
       })
    }
});
app.post('/api/reportexpense',requireLogin,async(req,res)=>{
    const{month,year}=req.body;
    const userid=req.session.user_id;
    try{
       const[expense]=await db.promise().query(
        "SELECT * FROM expenses WHERE MONTH(expense_date)=? AND YEAR(expense_date)=? AND user_id=?",
        [month,year,userid]
       );
       return res.json({
        success:true,
        expense:expense
       })
    }catch(err){
       console.log(err);
       return res.status(500).json({
        success:false
       })
    }
})
const PORT = process.env.PORT || 3000;

app.listen(PORT, '0.0.0.0', () => {
    console.log(`Server listening on ${PORT}`);
});
